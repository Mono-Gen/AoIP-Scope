import os
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeRemainingColumn
from rich.panel import Panel
from rich.markup import escape

class ConsoleManager:
    def __init__(self):
        # Configuration to prevent encoding issues in Windows environments
        self.console = Console(legacy_windows=True) if os.name == 'nt' else Console()
        
        # Determine a safe spinner based on console encoding (avoid Braille dots on CP932)
        encoding = getattr(self.console, "encoding", "utf-8")
        if encoding:
            encoding = encoding.lower()
        else:
            encoding = "utf-8"
        self.safe_spinner = "dots" if "utf" in encoding or "u8" in encoding else "line"
        self.safe_warn_icon = "⚠️" if "utf" in encoding or "u8" in encoding else "[!]"

    def print_banner(self, version: str):
        self.console.print(Panel.fit(
            f"[bold cyan]AoIP-Scope CLI[/bold cyan] v{version}\n[dim]Professional AoIP & Milan-AVB Diagnostic Tool[/dim]", 
            border_style="blue"
        ))

    def print_info(self, text: str):
        self.console.print(f"[dim]{text}[/dim]")

    def print_error(self, text: str):
        self.console.print(f"[red]Error: {text}[/red]")

    def print_warning(self, text: str):
        self.console.print(f"[yellow]{text}[/yellow]")

    def get_progress(self) -> Progress:
        return Progress(
            SpinnerColumn(self.safe_spinner),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeRemainingColumn(),
            console=self.console
        )

    def show_stream_table(self, analyzer, ans=None):
        streams = analyzer.streams
        # Nothing from the .ans dump is shown in this (measured) table; see show_ans_summary
        ptp_report = analyzer.ptp.get_report()
        
        # 1. Active RTP Streams Table (if any)
        if streams:
            table = Table(title="Active Audio Stream Inventory", border_style="dim", title_style="bold underline", show_lines=True)
            table.add_column("SSRC / Protocol", style="cyan", no_wrap=True)
            table.add_column("Source IP / Name", style="magenta", no_wrap=True)
            table.add_column("Dest IP:Port", style="magenta", no_wrap=True)
            table.add_column("Format", style="green", no_wrap=True)
            table.add_column("QoS (DSCP)", justify="center")
            table.add_column("Jitter (ms)", justify="right")
            table.add_column("Bandwidth", justify="right")
            table.add_column("Pkts", justify="right")
            table.add_column("Errs", justify="right", style="red")
            table.add_column("Payload Health", style="white")

            for ssrc, stream in streams.items():
                meta = stream.metadata
                is_avb = meta.protocol.startswith("AVB")
                vlan_str = f"\n[dim]VLAN: {meta.vlan_id}[/dim]" if meta.vlan_id else ""
                if is_avb and meta.pcp is not None:
                    vlan_str += f"\n[dim]PCP: {meta.pcp}[/dim]"
                
                fmt_str = "[dim]Unknown[/dim]"
                if meta.encoding:
                    sr_str = f"{meta.sample_rate}"
                    if getattr(meta, 'is_heuristic', False):
                        sr_str += "* (Inferred)"
                    if is_avb:
                        fmt_str = f"{meta.encoding}/{sr_str}/{meta.channels}\n({meta.ptime:.3f}ms, {meta.bit_depth}bit)"
                    else:
                        fmt_str = f"{meta.encoding}/{sr_str}/{meta.channels}\n({meta.ptime:.1f}ms, PT:{meta.payload_type})"
                
                dscp_label = str(meta.dscp)
                if is_avb:
                    dscp_label = f"PCP {meta.pcp}" if meta.pcp is not None else "[dim]untagged[/dim]"
                    if not meta.qos_compliant:
                        dscp_label = f"[bold red]{self.safe_warn_icon} {dscp_label}[/bold red]\n[dim red]Non-std[/dim red]"
                elif meta.dscp == 46: dscp_label = "[bold red]46 (EF)[/bold red]"
                elif meta.dscp == 34: dscp_label = "[bold yellow]34 (AF41)[/bold yellow]"
                elif meta.dscp == 56: dscp_label = "[bold magenta]56 (CS7)[/bold magenta]"
                
                if not meta.qos_compliant and not is_avb:
                    dscp_label = f"[bold red]{self.safe_warn_icon} {meta.dscp}[/bold red]\n[dim red]Non-std[/dim red]"

                max_jitter_ms = stream.stats['max_jitter'] * 1000
                jitter_style = "green" if max_jitter_ms < 2.0 else "yellow" if max_jitter_ms < 5.0 else "red"
                tq = stream.stats.get("timestamp_quality") or {}
                # 記録時刻が塊で並ぶときは * を付ける。原因は断定できない（送信側のバーストもあり得る）ので、色は変えない
                mark = "*" if tq.get("batched") else ""
                jitter_str = f"[{jitter_style}]{max_jitter_ms:.2f}{mark}[/]"

                name_str = f"\n[dim]{meta.session_name}[/dim]" if meta.session_name else f"\n[dim]{meta.src_mac}[/dim]"
                src_info = f"{meta.src_ip}{name_str}"
                
                ph = stream.stats.get("payload_health", {"status": "OK", "msg": "Not Analyzed"})
                if ph["status"] == "CRIT":
                    ph_str = f"[bold red][CRIT] {ph['msg']}[/bold red]"
                elif ph["status"] == "WARN":
                    ph_str = f"[bold yellow][WARN] {ph['msg']}[/bold yellow]"
                elif ph["status"] == "SKIP":
                    ph_str = f"[dim]{ph['msg']}[/dim]"
                else:
                    ph_str = f"[green][OK] {ph['msg']}[/green]"
                
                pps = stream.stats.get("avg_packet_rate_pps", 0.0)
                mbps = stream.stats.get("avg_bandwidth_mbps", 0.0)
                # L2 = Ethernet ヘッダ込み（AVB）、L3 = IP/UDP/RTP 以上（AES67/Dante）。説明は表の下に出す
                basis = stream.stats.get("bandwidth_basis")
                basis_txt = f" {basis}" if basis else ""
                bw_str = f"{pps:,.1f} pps\n({mbps:.3f} Mbps{basis_txt})"

                table.add_row(
                    f"0x{ssrc:08X}\n[dim]{meta.protocol}[/dim]{vlan_str}",
                    src_info,
                    meta.dst_ip if is_avb else f"{meta.dst_ip}:{meta.dst_port}",
                    fmt_str,
                    dscp_label,
                    jitter_str,
                    bw_str,
                    f"{len(stream.packets):,}",
                    str(sum(e["count"] for e in stream.error_log)),
                    ph_str
                )
            self.console.print(table)
            bases = {s.stats.get("bandwidth_basis") for s in streams.values()}
            if bases & {"L2", "L3"}:
                # 基準の違う Mbps 同士を比べて誤解しないよう、表に出た基準だけ説明する
                legend = {"L2": "L2 = Ethernet frame incl. VLAN tag (AVB)",
                          "L3": "L3 = IP/UDP/RTP and up (AES67/Dante)"}
                self.console.print("[dim]Bandwidth basis: " +
                                   "; ".join(legend[b] for b in ("L2", "L3") if b in bases) +
                                   ". Preamble, FCS and inter-frame gap are not included.[/dim]")
            if any((s.stats.get("timestamp_quality") or {}).get("batched") for s in streams.values()):
                self.console.print("[dim]Jitter values marked *: packet timestamps arrive in bursts, most likely "
                                   "batched by the capturing host, so the value may reflect the capture rather than "
                                   "the network. See Capture Notes below.[/dim]")

            # QoS alerts detail
            qos_issues = []
            for ssrc, stream in streams.items():
                if not stream.metadata.qos_compliant:
                    for alert in stream.metadata.qos_alerts:
                        qos_issues.append(f"Stream 0x{ssrc:08X}: {alert}")
            if qos_issues:
                self.console.print(f"\n[bold yellow]{self.safe_warn_icon} QoS Configuration Issues Detected:[/bold yellow]")
                for issue in qos_issues:
                    self.console.print(f"  [red]- {issue}[/red]")
        else:
            self.console.print(Panel.fit(
                "[yellow]No active RTP audio streams captured (Non-mirror / Access port mode?)[/yellow]\n"
                "[dim]Audio traffic is restricted. Listing control plane discovery below.[/dim]",
                title="Active RTP Stream Inventory", border_style="yellow"
            ))

        self._show_avtp_diagnostics(analyzer)

        # 2. mDNS / Dante Device Discovery Table
        dante_devices = analyzer.mdns.dante_devices
        if dante_devices:
            dev_table = Table(title="Discovered Dante & Network Devices", border_style="dim", title_style="bold underline")
            dev_table.add_column("IP Address", style="magenta")
            dev_table.add_column("Resolved Name", style="cyan")
            dev_table.add_column("Protocol / Type", style="green")

            for ip, info in sorted(dante_devices.items()):
                dev_table.add_row(ip, info["name"], info["type"])
            self.console.print(dev_table)

        # 3. SAP Advertised Streams Directory
        sap_configs = analyzer.sap_configs
        if sap_configs:
            sap_table = Table(title="SAP/SDP Stream Advertisements (AES67)", border_style="dim", title_style="bold underline")
            sap_table.add_column("Session Name", style="cyan")
            sap_table.add_column("Multicast Dest IP:Port", style="magenta")
            sap_table.add_column("Format", style="green")
            sap_table.add_column("PTP Clock Ref", style="yellow")

            for dst_ip, meta in sorted(sap_configs.items()):
                ptp_ref = meta.ts_refclk or 'N/A'
                fmt_str = f"{meta.encoding}/{meta.sample_rate}/{meta.channels} ({meta.ptime:.1f}ms)"
                sap_table.add_row(
                    meta.session_name,
                    f"{meta.dst_ip}:{meta.dst_port}",
                    fmt_str,
                    ptp_ref
                )
            self.console.print(sap_table)

        # PTP Status
        # UDP の PTP と gPTP (L2) は別々に表示する。gPTP しか無い AVB キャプチャで "GM: Unknown" を出さないよう、
        # UDP の行は UDP PTP が実際にあったとき（または gPTP も無いとき）だけ出す
        gptp = getattr(analyzer, "gptp", None)
        gptp_report = gptp.get_report() if gptp is not None else None
        has_gptp = bool(gptp_report and gptp_report["frames"])
        if not ptp_report.get("messages", 0) and not has_gptp:
            self.console.print("\n[bold]PTP Sync Status:[/bold] [dim]not present (no PTP or gPTP in this capture)[/dim]")
        elif ptp_report.get("messages", 0):
            health = '[green]OK[/green]' if ptp_report['is_healthy'] else '[red]WARNING[/red]'
            self.console.print(f"\n[bold]PTP Sync Status:[/bold] GM: [cyan]{ptp_report['current_gm']}[/cyan] | Changes: [yellow]{ptp_report['gm_changes_count']}[/yellow] | Health: {health}")
            for issue in ptp_report.get("issues", []):
                self.console.print(f"  [yellow]- {escape(issue)}[/yellow]")
        if has_gptp:
            self._show_gptp_status(gptp_report)
        
        # IGMP Status
        # キャプチャ全体の最後のパケット時刻で判定する（インベントリと同じ基準。音声ストリームが無くても正しく測れる）
        census_last = getattr(getattr(analyzer, "census", None), "last_ts", None)
        last_ts = census_last if census_last is not None else \
            max((s.packets[-1].pcap_ts for s in streams.values() if s.packets), default=0.0)
        igmp_report = analyzer.igmp.get_report(last_ts)
        self.console.print(f"\n[bold]IGMP & Network Health:[/bold]")
        self.console.print(f"Querier Status: {igmp_report['status_msg']}")
        if igmp_report['leave_events']:
            self.console.print(f"Leave Events  : {len(igmp_report['leave_events'])} Event(s) Detected")
            for e in igmp_report['leave_events'][:5]:
                self.console.print(f"  - {e['src_ip']} sent {e['type']} for {e['group_ip']} (at {e['ts']:.2f}s)")
        else:
            self.console.print(f"Leave Events  : [green]None[/green]")

    def _show_gptp_status(self, r):
        """gPTP (IEEE 802.1AS) の状態を表示する。"""
        health = '[green]OK[/green]' if r['is_healthy'] else '[red]WARNING[/red]'
        self.console.print(f"\n[bold]gPTP (802.1AS) Status:[/bold] GM: [cyan]{r['current_gm']}[/cyan] | "
                           f"Changes: [yellow]{r['gm_changes_count']}[/yellow] | Health: {health}")
        if r['gm_priority1'] is not None:
            self.console.print(f"  GM Quality : priority1 {r['gm_priority1']} / priority2 {r['gm_priority2']}, "
                               f"class {r['gm_clock_class']}, accuracy {r['gm_clock_accuracy']}, "
                               f"steps removed {r['steps_removed']}, domain {r['domain']}")
        for s in r['sync_senders'][:5]:
            avg = f"{s['avg_sync_interval_ms']:.1f} ms" if s['avg_sync_interval_ms'] is not None else "n/a"
            nominal = f"{s['nominal_interval_ms']:g} ms" if s['nominal_interval_ms'] is not None else "n/a"
            fu = f"{s['avg_follow_up_interval_ms']:.1f} ms" if s['avg_follow_up_interval_ms'] is not None else "n/a"
            self.console.print(f"  Sync       : {s['port']}  avg {avg} (nominal {nominal}), "
                               f"Follow_Up avg {fu}, {s['sync_count']:,} Sync")
        if len(r['sync_senders']) > 5:
            self.console.print(f"  ... and {len(r['sync_senders']) - 5} more Sync sender(s)")
        if r['non_gptp_frames'] or r['malformed_frames']:
            self.console.print(f"  Not decoded: {r['non_gptp_frames']:,} non-802.1AS PTP frame(s), "
                               f"{r['malformed_frames']:,} malformed frame(s)")
        for issue in r['health_issues']:
            self.console.print(f"  [yellow]![/yellow] {escape(issue)}")

    def _show_avtp_diagnostics(self, analyzer):
        """AVB パケットを解析に使えなかった理由を表示する（ストリームが表に出ない理由を利用者が追えるように）。"""
        # 文言はインベントリ TXT と共通（同じ内容を2か所で組み立てない）
        try:
            from backend.engine.inventory import avtp_notes, capture_notes
        except ImportError:
            from engine.inventory import avtp_notes, capture_notes
        # キャプチャ全体の注意（読み切れない、処理できなかったパケット等）と AVB 固有の注意を分けて出す
        for title, lines in (("Capture Notes", capture_notes(analyzer)), ("AVB/AVTP Decode Notes", avtp_notes(analyzer))):
            if lines:
                self.console.print(f"\n[bold yellow]{self.safe_warn_icon} {title}:[/bold yellow]")
                for line in lines:
                    self.console.print(f"  [yellow]- {escape(line)}[/yellow]")

    def show_ans_summary(self, ans):
        """Device-reported (.ans) section. Always carries the caveat; never mixed into the measured tables."""
        try:
            from backend.engine.ans_crosscheck import CAVEAT
        except ImportError:
            from engine.ans_crosscheck import CAVEAT
        self.console.print(Panel(CAVEAT, title=f"Device-reported snapshot: {escape(ans.file)}",
                                 border_style="yellow", title_align="left"))
        if not ans.parsed:
            self.console.print(f"[red]Could not use the .ans file: {escape(str(ans.error))}[/red]")
            return
        cc = ans.cross_check
        if cc["status"] != "compared":
            self.console.print(f"[yellow]{escape(str(cc['reason']))}[/yellow]")
            return

        if cc["streams"]:
            table = Table(title="Cross-check (measured in pcap vs reported in dump)", border_style="dim",
                          title_style="bold underline", show_lines=True)
            table.add_column("Stream ID", style="cyan", no_wrap=True)
            table.add_column("Reported by", style="magenta")
            table.add_column("MATCH", justify="right", style="green")
            table.add_column("MISMATCH", justify="right", style="red")
            table.add_column("N/C", justify="right", style="dim")
            table.add_column("Details")
            for e in cc["streams"]:
                rb = e["reported_by"]
                who = f"{escape(str(rb['entity_name']))}\nout#{rb['stream_index']}" if rb else "[dim]-[/dim]"
                details = [f"{f['field']}: measured {escape(str(f['measured']))} / reported {escape(str(f['reported']))}"
                           for f in e["fields"] if f["status"] == "MISMATCH"]
                if e["reason"]:
                    details.append(escape(e["reason"]))
                s = e["summary"]
                table.add_row(e["stream_id"], who, str(s["MATCH"]), str(s["MISMATCH"]), str(s["NOT_COMPARABLE"]),
                              "\n".join(details) if details else "[dim]-[/dim]")
            self.console.print(table)

        if cc["unpaired_reported"] or cc["outputs_without_identity"]:
            self.console.print(f"[dim]Reported but not analyzed here: {len(cc['unpaired_reported'])} stream(s) with an id, "
                               f"{cc['outputs_without_identity']} output(s) without a stream id. Not a mismatch "
                               f"(other link/network, not streaming, or non-audio such as CRF).[/dim]")
        for ent in cc["unsupported_entities"]:
            self.console.print(f"[yellow]Skipped device {escape(str(ent['name']))}: {escape(str(ent['reason']))}[/yellow]")
        if cc["device_reported_nonzero_counters"]:
            self.console.print("[bold yellow]Device-reported counters that are non-zero (cumulative, time of dump):[/bold yellow]")
            for c in cc["device_reported_nonzero_counters"]:
                self.console.print(f"  - {escape(str(c['entity_name']))} input#{c['stream_index']}: {c['counter']} = {c['value']}")
            self.console.print("[dim]  Occurrence time, link and relation to this capture are unknown.[/dim]")

    def show_interface_list(self, interfaces):
        table = Table(title="Available Network Interfaces", border_style="dim", title_style="bold underline")
        table.add_column("Index", style="cyan", justify="right")
        table.add_column("Interface Name / Description", style="green")
        table.add_column("IP Address", style="magenta")
        table.add_column("MAC Address", style="yellow")
        
        for idx, iface in enumerate(interfaces, 1):
            desc = iface["description"] if iface["description"] else "No description"
            name_str = f"[bold]{iface['name']}[/bold]\n[dim]{desc}[/dim]"
            table.add_row(
                str(idx),
                name_str,
                iface["ip"] if iface["ip"] else "[dim]N/A[/dim]",
                iface["mac"] if iface["mac"] else "[dim]N/A[/dim]"
            )
        self.console.print(table)

    def status(self, text: str):
        return self.console.status(text, spinner=self.safe_spinner)
