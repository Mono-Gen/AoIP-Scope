import json
import os
from datetime import datetime
from typing import Dict

class ReportGenerator:
    VERSION = "0.12.1"

    @staticmethod
    def generate(analyzer, output_dir: str = ".", ans=None) -> str:
        # Use filename only (avoiding absolute paths)
        pcap_filename = os.path.basename(analyzer.pcap_path)
        report_name = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        # Determine overall PCAP capture time range from all stream packets
        all_timestamps = [
            p.pcap_ts
            for stream in analyzer.streams.values()
            for p in stream.packets
        ]
        capture_start = min(all_timestamps) if all_timestamps else None
        capture_end   = max(all_timestamps) if all_timestamps else None
        capture_duration = round(capture_end - capture_start, 3) if (capture_start and capture_end) else None

        # Current timestamp used for IGMP health check
        # 画面表示・インベントリと同じく、キャプチャ全体の最後のパケット時刻を基準にする
        census_last = getattr(getattr(analyzer, "census", None), "last_ts", None)
        current_ts = census_last if census_last is not None else (capture_end or 0.0)

        data = {
            "tool_version": ReportGenerator.VERSION,
            "pcap_file": pcap_filename,
            "report_timestamp": datetime.now().isoformat(),
            "capture_range": {
                "start_unix": round(capture_start, 6) if capture_start else None,
                "end_unix":   round(capture_end,   6) if capture_end   else None,
                "duration_sec": capture_duration
            },
            "ptp_analysis": analyzer.ptp.get_report(),
            # gPTP (IEEE 802.1AS, L2)。UDP の PTP とは別に出す
            "gptp_analysis": analyzer.gptp.get_report(),
            "igmp_analysis": analyzer.igmp.get_report(current_ts),
            "mdns_devices": analyzer.mdns.dante_devices,
            # AVB パケットを使えなかった理由（ストリーム単位の内訳は各ストリームの format.observed）
            "avtp_diagnostics": {
                "skipped_streams": {f"0x{sid:016X}": reason
                                    for sid, reason in getattr(analyzer, "avtp_skipped", {}).items()},
                "decode_errors": dict(getattr(analyzer, "avtp_errors", {})),
            },
            # AVB 以外のパケット処理で起きた例外（"場所: 型: メッセージ" -> 件数）と、ファイルの読み込みエラー
            "capture_diagnostics": {
                "packet_errors": dict(getattr(analyzer, "packet_errors", {})),
                "read_error": getattr(analyzer, "read_error", None),
                "analysis_error": getattr(analyzer, "analysis_error", None),
            },
            "streams": {}
        }

        for ssrc, stream in analyzer.streams.items():
            m = stream.metadata
            packets = stream.packets

            # --- Packet loss summary ---
            total_lost = sum(e["count"] for e in stream.error_log)
            total_received = len(packets)
            total_expected = total_received + total_lost
            loss_rate_pct = round(total_lost / total_expected * 100, 3) if total_expected > 0 else 0.0

            # --- Jitter (average over all packets) ---
            jitter_values = [p.jitter for p in packets if p.jitter > 0]
            avg_jitter_ms = round((sum(jitter_values) / len(jitter_values)) * 1000, 3) if jitter_values else 0.0
            max_jitter_ms = round(stream.stats["max_jitter"] * 1000, 3)

            # --- Stream duration ---
            duration_sec = round(packets[-1].pcap_ts - packets[0].pcap_ts, 3) if len(packets) >= 2 else 0.0

            data["streams"][f"0x{ssrc:08X}"] = {
                "session_name": m.session_name,
                "protocol": m.protocol,
                "is_heuristic": m.is_heuristic,
                "network": {
                    "src_ip":  m.src_ip,  "src_mac": m.src_mac,
                    "dst_ip":  m.dst_ip,  "dst_mac": m.dst_mac,
                    "dst_port": m.dst_port,
                    "vlan_id": m.vlan_id,
                    "dscp":    m.dscp,
                    **({"pcp": m.pcp} if m.protocol.startswith("AVB") else {}),
                    "min_ttl": stream.stats["min_ttl"] if stream.stats["max_ttl"] else None,  # L2 (AVB) has no TTL
                    "max_ttl": stream.stats["max_ttl"] if stream.stats["max_ttl"] else None,
                    "qos_compliant": m.qos_compliant,
                    "qos_alerts": m.qos_alerts
                },
                "format": {
                    "encoding":     m.encoding,
                    "sample_rate":  m.sample_rate,
                    "channels":     m.channels,
                    "ptime_ms":     m.ptime,
                    "payload_type": m.payload_type,
                    **({"bit_depth": m.bit_depth,
                        "samples_per_frame": m.samples_per_frame,
                        "observed": stream.stats.get("avb_observed")} if m.protocol.startswith("AVB") else {})
                },
                "timing_sdp": {
                    "clock_domain": m.clock_domain,
                    "ts_refclk":    m.ts_refclk,
                    "mediaclk":     m.mediaclk
                },
                "stats": {
                    "packet_count":   total_received,
                    "loss_count":     total_lost,
                    "loss_rate_pct":  loss_rate_pct,
                    "avg_jitter_ms":  avg_jitter_ms,
                    "max_jitter_ms":  max_jitter_ms,
                    "avg_bandwidth_mbps": stream.stats.get("avg_bandwidth_mbps", 0.0),
                    # "L2" = Ethernet フレーム（VLAN タグ込み、AVB） / "L3" = IP/UDP/RTP 以上（AES67/Dante）
                    "bandwidth_basis": stream.stats.get("bandwidth_basis"),
                    # 記録時刻のまとめ打ち判定（batched が true なら jitter の値は当てにならない）。判定できないときは null
                    "timestamp_quality": stream.stats.get("timestamp_quality"),
                    "avg_packet_rate_pps": stream.stats.get("avg_packet_rate_pps", 0.0),
                    "duration_sec":   duration_sec
                },
                "payload_health": stream.stats.get("payload_health", {
                    "status": "SKIP",
                    "msg": "Not Analyzed",
                    "clip_events": [],
                    "silence_events": []
                }),
                "errors": stream.error_log
            }

        if ans is not None:
            # Device-reported data lives in its own sections and never alters the measured values above
            try:
                from backend.engine.ans_crosscheck import report_sections
            except ImportError:
                from engine.ans_crosscheck import report_sections
            data.update(report_sections(ans))

        target_path = os.path.join(output_dir, report_name)
        with open(target_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

        return report_name

