"""
PCAP インベントリ（このキャプチャに何が入っているか）を作り、テキストに整形する。

build_inventory() が中身を1か所で作り（SSOT）、render_inventory_txt() はそれを文字にするだけ。
解析結果（PcapAnalyzer）は読むだけで変更しない。
"""
import os
import re
from datetime import datetime, timezone
from typing import List, Optional

try:
    from .traffic_census import ETHERTYPE_NAMES, AVTP_SUBTYPE_NAMES, IP_PROTO_NAMES, LLC_8023
except ImportError:
    from engine.traffic_census import ETHERTYPE_NAMES, AVTP_SUBTYPE_NAMES, IP_PROTO_NAMES, LLC_8023

# C0/C1 制御文字に加え、行区切り (U+2028/2029) と双方向テキストの制御 (U+200E/200F, U+202A-202E, U+2066-2069)。
# 後者はエディタ上で行を分けたり文字の並びを入れ替えて見せたりできるため、外部由来の文字列からは除く。
_CONTROL_CHARS = re.compile("[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def clean(text) -> str:
    """機器名など外部由来の文字列から制御文字を除く（TXT の行や端末表示を崩さないため）。"""
    return _CONTROL_CHARS.sub("?", str(text))


def capture_notes(analyzer) -> List[str]:
    """キャプチャファイル全体に関わる注意（読み切れなかった、Ethernet 以外など）。"""
    lines = []
    if getattr(analyzer, "read_error", None):
        lines.append(f"The capture file could not be read to the end: {clean(analyzer.read_error)}. "
                     "Counts cover only the packets before that point.")
    if getattr(analyzer, "analysis_error", None):
        lines.append(f"Post-processing of the streams failed: {clean(analyzer.analysis_error)}. "
                     "Stream statistics (bandwidth, payload health) may be incomplete.")
    linktype = analyzer.census.linktype
    if linktype != 1:
        lines.append(f"Link type {linktype} is not Ethernet: the protocol breakdown and the device list are not "
                     "available, only the totals.")
    for msg, count in getattr(analyzer, "packet_errors", {}).items():
        lines.append(f"{count:,} packet(s) could not be processed ({clean(msg)})")
    if analyzer.census.ip_fragments:
        lines.append(f"{analyzer.census.ip_fragments:,} non-first IPv4 fragment(s) are counted under IPv4 but "
                     "not classified by UDP use.")
    for sid, stream in analyzer.streams.items():
        tq = stream.stats.get("timestamp_quality") or {}
        if tq.get("batched"):
            sid_txt = stream_id_text(sid, stream.metadata.protocol.startswith("AVB"))
            lines.append(f"Stream {sid_txt}: packet timestamps arrive in bursts "
                         f"({tq['short_gap_fraction']:.0%} of packet gaps are shorter than a quarter of the "
                         f"{tq['nominal_interval_ms']:g} ms packet interval; median gap {tq['median_gap_ms']:g} ms). "
                         "This is most likely the capturing host batching timestamps, in which case jitter reflects "
                         "the capture rather than the network; a bursting sender or switch can look the same. "
                         "Confirm with a hardware-timestamped capture.")
    return lines


def stream_id_text(sid: int, is_avb: bool) -> str:
    return f"0x{sid:016X}" if is_avb else f"0x{sid:08X}"


def avtp_notes(analyzer) -> List[str]:
    """AVB パケットを解析に使えなかった理由の一覧。画面表示とインベントリで共通に使う。"""
    lines = []
    for sid, reason in getattr(analyzer, "avtp_skipped", {}).items():
        lines.append(f"Stream 0x{sid:016X} not analyzed: {clean(reason)}")
    for sid, stream in analyzer.streams.items():
        obs = stream.stats.get("avb_observed") or {}
        if obs.get("snaplen_truncated_packets"):
            lines.append(f"Stream 0x{sid:016X}: {obs['snaplen_truncated_packets']} packet(s) truncated by the capture "
                         "(snaplen too small); counted as loss")
        if obs.get("rejected_packets"):
            lines.append(f"Stream 0x{sid:016X}: {obs['rejected_packets']} packet(s) with a different or "
                         "malformed format were not decoded")
    for msg, count in getattr(analyzer, "avtp_errors", {}).items():
        lines.append(f"Internal error while decoding AVTP ({count} packet(s)): {clean(msg)}")
    return lines


def _file_format(path: str) -> str:
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
    except OSError:
        return "unknown"
    if magic == b"\x0a\x0d\x0d\x0a":
        return "pcapng"
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return "pcap"
    return "unknown"


def _stream_entry(sid, stream, reported_names: dict) -> dict:
    m = stream.metadata
    is_avb = m.protocol.startswith("AVB")
    packets = stream.packets
    duration = (packets[-1].pcap_ts - packets[0].pcap_ts) if len(packets) >= 2 else 0.0
    if is_avb:
        qos = f"VLAN {m.vlan_id} PCP {m.pcp}" if m.vlan_id is not None else "untagged"
        source, dest = m.src_mac, m.dst_mac
        fmt = f"{m.encoding}/{m.sample_rate}Hz/{m.channels}ch"
    else:
        qos = f"DSCP {m.dscp}" + (f" VLAN {m.vlan_id}" if m.vlan_id is not None else "")
        source, dest = m.src_ip, f"{m.dst_ip}:{m.dst_port}"
        fmt = f"{m.encoding}/{m.sample_rate}Hz/{m.channels}ch" if m.encoding else "unknown format"
    return {
        "id": stream_id_text(sid, is_avb),
        "protocol": m.protocol,
        "name": clean(m.session_name) if m.session_name else None,
        "reported_by": reported_names.get(sid),
        "source": source,
        "destination": dest,
        "format": fmt,
        "qos": qos,
        "packets": len(packets),
        "loss": sum(e.get("count", 0) for e in stream.error_log),
        "duration_sec": round(duration, 3),
    }


def build_inventory(analyzer, pcap_path: str, ans=None, tool_version: Optional[str] = None,
                    now: Optional[datetime] = None) -> dict:
    census = analyzer.census
    now = now or datetime.now().astimezone()

    # .ans を渡されたときだけ、照合できたストリームに「機器申告」の名前を添える
    reported_names = {}
    if ans is not None and getattr(ans, "cross_check", None):
        for s in ans.cross_check.get("streams", []):
            ref = s.get("reported_by")
            if ref and ref.get("entity_name"):
                reported_names[int(s["stream_id"], 16)] = clean(ref["entity_name"])

    # 送信元 MAC ごとに、そこから出ている音声ストリームと mDNS 名を結びつける
    talker_streams = {}
    for sid, stream in analyzer.streams.items():
        m = stream.metadata
        if m.src_mac:
            talker_streams.setdefault(m.src_mac, []).append(stream_id_text(sid, m.protocol.startswith("AVB")))
    mdns = analyzer.mdns.dante_devices
    devices = []
    for mac, info in sorted(census.sources.items(), key=lambda kv: -kv[1]["packets"]):
        names = sorted({clean(mdns[ip]["name"]) for ip in info["ipv4"] if ip in mdns})
        devices.append({"mac": mac, "packets": info["packets"], "ipv4": list(info["ipv4"]),
                        "mdns_names": names, "talker_of": talker_streams.get(mac, [])})

    # ポート 319/320 宛てでも PTP として読めなかったもの（短すぎる等）は「PTP あり」に数えない
    ptp = analyzer.ptp.get_report() if analyzer.ptp.messages else None
    # gPTP は解析器が 0x88F7 フレームを受け取ったときだけ出す（UDP の PTP とは別枠）
    gptp_analyzer = getattr(analyzer, "gptp", None)
    gptp = gptp_analyzer.get_report() if gptp_analyzer is not None and gptp_analyzer.frames else None
    igmp = analyzer.igmp.get_report(census.last_ts or 0.0)

    return {
        "tool_version": tool_version,
        "generated": now.isoformat(timespec="seconds"),
        "file": {
            "name": os.path.basename(pcap_path),
            "size_bytes": os.path.getsize(pcap_path) if os.path.exists(pcap_path) else None,
            "format": _file_format(pcap_path),
        },
        "capture": {
            "packets": census.packets,
            "bytes": census.bytes,
            "start_unix": census.first_ts,
            "end_unix": census.last_ts,
            "duration_sec": round(census.last_ts - census.first_ts, 3) if census.first_ts is not None else None,
            "vlan_tagged_packets": census.vlan_tagged,
            "too_short_packets": census.too_short,
        },
        "ethertypes": [
            {"value": "length", "name": "IEEE 802.3 LLC (e.g. STP)", "packets": n} if t == LLC_8023 else
            {"value": f"0x{t:04X}", "name": ETHERTYPE_NAMES.get(t, "unknown"), "packets": n}
            for t, n in sorted(census.ethertypes.items(), key=lambda kv: -kv[1])
        ],
        "avtp_subtypes": [
            {"value": f"0x{t:02X}", "name": AVTP_SUBTYPE_NAMES.get(t, "unknown"), "packets": n}
            for t, n in sorted(census.avtp_subtypes.items(), key=lambda kv: -kv[1])
        ],
        "ip_protocols": [
            {"value": p, "name": IP_PROTO_NAMES.get(p, "unknown"), "packets": n}
            for p, n in sorted(census.ip_protocols.items(), key=lambda kv: -kv[1])
        ],
        "udp_kinds": [{"name": k, "packets": n} for k, n in sorted(census.udp_kinds.items(), key=lambda kv: -kv[1])],
        "devices": devices,
        "devices_overflow": {"macs": census.sources_overflow_macs, "packets": census.sources_overflow_packets},
        "streams": [_stream_entry(sid, s, reported_names) for sid, s in analyzer.streams.items()],
        "sap_sessions": [
            {"destination": clean(dst), "name": clean(meta.session_name) if meta.session_name else None}
            for dst, meta in analyzer.sap_configs.items()
        ],
        "clock": {
            "ptp": ptp,
            "gptp_frames": census.ethertypes.get(0x88F7, 0),
            "gptp": gptp,
        },
        "igmp": igmp["status_msg"],
        "notes": capture_notes(analyzer) + avtp_notes(analyzer),
        "ans_file": clean(ans.file) if ans is not None else None,
        "ans_error": clean(ans.error) if ans is not None and not ans.parsed else None,
    }


def _fmt_time(ts: Optional[float]) -> str:
    if ts is None:
        return "-"
    # 表示は実行環境のローカルタイムゾーン（オフセットを併記して曖昧さをなくす）。
    # Windows は 1970 年直後などの時刻をローカル変換できない（OSError）ので、その場合は UTC で出す。
    utc = datetime.fromtimestamp(ts, tz=timezone.utc)
    try:
        dt = utc.astimezone()
    except (OSError, OverflowError, ValueError):
        dt = utc
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + dt.strftime(" %z")


def _fmt_size(n: Optional[int]) -> str:
    if n is None:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def render_inventory_txt(inv: dict) -> str:
    out = []
    title = "AoIP-Scope Inventory" + (f"  v{inv['tool_version']}" if inv.get("tool_version") else "")
    out += [title, "=" * len(title)]
    f, c = inv["file"], inv["capture"]
    out.append(f"File       : {f['name']} ({_fmt_size(f['size_bytes'])}, {f['format']})")
    out.append(f"Captured   : {_fmt_time(c['start_unix'])}  ->  {_fmt_time(c['end_unix'])}")
    dur = f"{c['duration_sec']:.3f} s" if c["duration_sec"] is not None else "-"
    out.append(f"Duration   : {dur}, {c['packets']:,} packets, {_fmt_size(c['bytes'])}"
               f" ({c['vlan_tagged_packets']:,} VLAN-tagged)")
    out.append(f"Generated  : {inv['generated']}")
    if inv.get("ans_error"):
        out.append(f".ans file  : {inv['ans_file']} could not be used: {inv['ans_error']}")
    elif inv.get("ans_file"):
        out.append(f".ans file  : {inv['ans_file']} (device-reported names are marked 'reported by')")

    out += ["", "[Protocols]"]
    if not inv["ethertypes"]:
        out.append("  none")
    for e in inv["ethertypes"]:
        out.append(f"  {e['name']:<26} {e['value']}  {e['packets']:>10,}")
        if e["value"] == "0x22F0":
            for s in inv["avtp_subtypes"]:
                out.append(f"      {s['name']:<22} {s['value']}    {s['packets']:>10,}")
        if e["value"] == "0x0800":
            for p in inv["ip_protocols"]:
                out.append(f"      {p['name']:<22} {p['value']:<6} {p['packets']:>10,}")
                if p["name"] == "UDP":
                    for u in inv["udp_kinds"]:
                        out.append(f"          {u['name']:<32} {u['packets']:>8,}")
    if c["too_short_packets"]:
        out.append(f"  {'(shorter than Ethernet header)':<26}         {c['too_short_packets']:>10,}")

    out += ["", "[Devices]  (source MAC addresses, by packet count)"]
    if not inv["devices"]:
        out.append("  none")
    for d in inv["devices"]:
        out.append(f"  {d['mac']}  {d['packets']:>10,} pkts")
        if d["ipv4"]:
            out.append(f"      IPv4        : {', '.join(d['ipv4'])}")
        if d["mdns_names"]:
            out.append(f"      mDNS name   : {', '.join(d['mdns_names'])}")
        if d["talker_of"]:
            out.append(f"      Audio talker: {', '.join(d['talker_of'])}")
    ov = inv["devices_overflow"]
    if ov["packets"]:
        out.append(f"  ... and {ov['macs']:,}+ more source MACs ({ov['packets']:,} packets), not listed")

    out += ["", "[Audio Streams]"]
    if not inv["streams"]:
        out.append("  none")
    for s in inv["streams"]:
        label = f"  {s['id']}  {s['protocol']}  {s['format']}  {s['qos']}"
        out.append(label)
        if s["name"]:
            out.append(f"      Name        : {s['name']}")
        if s["reported_by"]:
            out.append(f"      Reported by : {s['reported_by']} (from .ans, not measured)")
        out.append(f"      {s['source']}  ->  {s['destination']}")
        out.append(f"      {s['packets']:,} pkts, loss {s['loss']:,}, {s['duration_sec']:.3f} s")
    if inv["sap_sessions"]:
        out += ["", "[SAP Announcements]"]
        for s in inv["sap_sessions"]:
            out.append(f"  {s['destination']}  {s['name'] or '(no name)'}")

    out += ["", "[Clock]"]
    ptp = inv["clock"]["ptp"]
    if ptp:
        out.append(f"  PTP (UDP)   : GM {ptp['current_gm']}, domain {ptp['domain']}, "
                   f"GM changes {ptp['gm_changes_count']}, {'OK' if ptp['is_healthy'] else 'WARNING'}")
        for issue in ptp.get("issues", []):
            out.append(f"                - {clean(issue)}")
    else:
        out.append("  PTP (UDP)   : not present")
    g = inv["clock"]["gptp_frames"]
    out += _gptp_lines(inv["clock"].get("gptp"), g)
    out.append(f"  IGMP        : {inv['igmp']}")

    out += ["", "[Notes]"]
    out += [f"  - {n}" for n in inv["notes"]] or ["  none"]
    return "\n".join(out) + "\n"


def _gptp_lines(gptp: Optional[dict], frames: int) -> List[str]:
    """[Clock] 節の gPTP (L2) 部分。"""
    if not gptp:
        return [f"  gPTP (L2)   : {frames:,} frames present, not analyzed" if frames else "  gPTP (L2)   : not present"]
    pad = " " * 16
    if gptp["gm_priority1"] is not None:
        lines = [f"  gPTP (L2)   : GM {gptp['current_gm']}, domain {gptp['domain']}, "
                 f"GM changes {gptp['gm_changes_count']}, {'OK' if gptp['is_healthy'] else 'WARNING'}",
                 f"{pad}priority1 {gptp['gm_priority1']}, priority2 {gptp['gm_priority2']}, "
                 f"class {gptp['gm_clock_class']}, accuracy {gptp['gm_clock_accuracy']}, "
                 f"steps removed {gptp['steps_removed']}"]
    else:
        lines = [f"  gPTP (L2)   : GM unknown (no Announce), {'OK' if gptp['is_healthy'] else 'WARNING'}"]
    for s in gptp["sync_senders"][:5]:
        avg = f"{s['avg_sync_interval_ms']:.1f} ms" if s["avg_sync_interval_ms"] is not None else "n/a"
        nominal = f"{s['nominal_interval_ms']:g} ms" if s["nominal_interval_ms"] is not None else "n/a"
        lines.append(f"{pad}Sync from {s['port']}: {s['sync_count']:,} Sync / {s['follow_up_count']:,} Follow_Up, "
                     f"avg interval {avg} (nominal {nominal})")
    if len(gptp["sync_senders"]) > 5:
        lines.append(f"{pad}... and {len(gptp['sync_senders']) - 5} more Sync sender(s)")
    msgs = ", ".join(f"{k} {n:,}" for k, n in gptp["messages"].items())
    lines.append(f"{pad}{gptp['frames']:,} frames: {msgs or 'none decoded'}")
    other = []
    if gptp["non_gptp_frames"]:
        other.append(f"{gptp['non_gptp_frames']:,} non-802.1AS PTP frame(s) not analyzed")
    if gptp["malformed_frames"]:
        other.append(f"{gptp['malformed_frames']:,} malformed frame(s)")
    if other:
        lines.append(pad + "; ".join(other))
    lines += [f"{pad}! {clean(i)}" for i in gptp["health_issues"]]
    return lines


def write_inventory(path: str, text: str):
    # UTF-8（BOM なし）。改行は OS 既定に任せる
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
