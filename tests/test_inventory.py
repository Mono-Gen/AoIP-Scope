"""
PCAP インベントリ（--inventory）のテスト。
合成したフレームの数と種類から期待値を決める（出力そのものから値を写さない）。

Run from the project root:
    pytest tests/test_inventory.py -v
"""
import os
import struct
import subprocess
import sys
from datetime import datetime, timezone

import dpkt
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
for p in (ROOT, TESTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from backend.engine.inventory import build_inventory, render_inventory_txt, clean
from backend.engine.pcap_analyzer import PcapAnalyzer
from backend.engine.traffic_census import TrafficCensus, classify_udp
from test_avtp import STREAM_ID, SRC_MAC, make_aaf_header, make_frame, write_pcap

OTHER_MAC = bytes.fromhex("021122334466")
PTP_MAC = bytes.fromhex("0211223344aa")


def ipv4_udp_frame(src_mac, src_ip, dst_ip, sport, dport, payload=b"\x00" * 8, vlan=None):
    """最小限の Ethernet/IPv4/UDP フレーム（チェックサムは解析に使わないので 0）。"""
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     bytes(map(int, src_ip.split("."))), bytes(map(int, dst_ip.split(".")))) + udp
    eth = bytes.fromhex("01005e000181") + src_mac
    if vlan is not None:
        eth += struct.pack(">HH", 0x8100, vlan)
    return eth + struct.pack(">H", 0x0800) + ip


def arp_frame(src_mac):
    return b"\xff" * 6 + src_mac + struct.pack(">H", 0x0806) + bytes(28)


# 構成: AAF 20 / CRF 3 / ADP 2 / PTP(UDP 319) 4 / mDNS 1 / ARP 2 / 短すぎるフレーム 1  = 合計 33
N_AAF, N_CRF, N_ADP, N_PTP, N_MDNS, N_ARP, N_SHORT = 20, 3, 2, 4, 1, 2, 1
TOTAL = N_AAF + N_CRF + N_ADP + N_PTP + N_MDNS + N_ARP + N_SHORT
T0 = 1_700_000_000.0


def build_capture(tmp_path):
    frames = []
    for i in range(N_AAF):
        frames.append(make_frame(make_aaf_header(i, i * 125_000, bytes(6 * 2 * 4))))
    for i in range(N_CRF):
        frames.append(make_frame(make_aaf_header(i, 0, bytes(8), subtype=0x04)))
    for i in range(N_ADP):
        f = make_frame(make_aaf_header(i, 0, bytes(8), subtype=0xFA), vlan=None)
        frames.append(f[:6] + OTHER_MAC + f[12:])
    for _ in range(N_PTP):
        frames.append(ipv4_udp_frame(PTP_MAC, "192.0.2.10", "224.0.1.129", 319, 319))
    for _ in range(N_MDNS):
        frames.append(ipv4_udp_frame(OTHER_MAC, "192.0.2.20", "224.0.0.251", 5353, 5353))
    for _ in range(N_ARP):
        frames.append(arp_frame(OTHER_MAC))
    frames.append(b"\x00" * 10)
    path = str(tmp_path / "mix.pcap")
    write_pcap(path, [(T0 + n * 0.001, f) for n, f in enumerate(frames)])
    a = PcapAnalyzer(path)
    a.run()
    return path, a


@pytest.fixture
def capture(tmp_path):
    return build_capture(tmp_path)


def counts(items, key="value"):
    return {i[key]: i["packets"] for i in items}


class TestCensus:
    def test_totals_and_time_range(self, capture):
        path, a = capture
        inv = build_inventory(a, path)
        assert inv["capture"]["packets"] == TOTAL
        assert inv["capture"]["too_short_packets"] == N_SHORT
        assert inv["capture"]["start_unix"] == pytest.approx(T0)
        assert inv["capture"]["duration_sec"] == pytest.approx((TOTAL - 1) * 0.001, abs=1e-6)
        assert inv["capture"]["vlan_tagged_packets"] == N_AAF + N_CRF   # make_frame の既定は VLAN 2

    def test_ethertypes_and_avtp_subtypes(self, capture):
        path, a = capture
        inv = build_inventory(a, path)
        assert counts(inv["ethertypes"]) == {"0x22F0": N_AAF + N_CRF + N_ADP, "0x0800": N_PTP + N_MDNS,
                                             "0x0806": N_ARP}
        assert counts(inv["avtp_subtypes"]) == {"0x02": N_AAF, "0x04": N_CRF, "0xFA": N_ADP}
        assert counts(inv["ip_protocols"]) == {17: N_PTP + N_MDNS}
        assert counts(inv["udp_kinds"], "name") == {"PTP (319/320)": N_PTP, "mDNS (5353)": N_MDNS}

    def test_devices_link_mac_ip_and_talker(self, capture):
        path, a = capture
        devs = {d["mac"]: d for d in build_inventory(a, path)["devices"]}
        talker = devs[SRC_MAC.hex(":")]
        assert talker["packets"] == N_AAF + N_CRF
        assert talker["talker_of"] == [f"0x{STREAM_ID:016X}"]
        other = devs[OTHER_MAC.hex(":")]
        assert other["packets"] == N_ADP + N_MDNS + N_ARP
        assert other["ipv4"] == ["192.0.2.20"]
        assert devs[PTP_MAC.hex(":")]["ipv4"] == ["192.0.2.10"]

    def test_census_does_not_change_the_analysis(self, capture):
        _, a = capture
        s = a.streams[STREAM_ID]
        assert len(a.streams) == 1 and len(s.packets) == N_AAF and s.error_log == []

    def test_source_mac_list_is_capped(self, monkeypatch):
        monkeypatch.setattr(TrafficCensus, "MAX_SOURCES", 3)
        c = TrafficCensus()
        for i in range(5):
            c.add(float(i), arp_frame(bytes([2, 0, 0, 0, 0, i])))
        c.add(9.0, arp_frame(bytes([2, 0, 0, 0, 0, 4])))          # 上限超えの MAC が2回目に来ても1つと数える
        assert len(c.sources) == 3
        assert (c.sources_overflow_macs, c.sources_overflow_packets) == (2, 3)

    @pytest.mark.parametrize("sport,dport,kind", [
        (319, 319, "PTP (319/320)"), (50000, 320, "PTP (319/320)"), (9875, 9875, "SAP (9875)"),
        (5353, 5353, "mDNS (5353)"), (14336, 14400, "Dante unicast audio (14336-15359)"),
        (40000, 8700, "Dante control"), (5004, 5004, "Other UDP"),
    ])
    def test_udp_classification(self, sport, dport, kind):
        assert classify_udp(sport, dport) == kind


class TestRender:
    def test_text_has_every_section_and_the_counts(self, capture):
        path, a = capture
        txt = render_inventory_txt(build_inventory(a, path, tool_version="9.9.9",
                                                   now=datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)))
        for section in ("[Protocols]", "[Devices]", "[Audio Streams]", "[Clock]", "[Notes]"):
            assert section in txt
        assert "AoIP-Scope Inventory  v9.9.9" in txt
        assert "Generated  : 2026-01-02T03:04:05+00:00" in txt
        assert f"{TOTAL:,} packets" in txt
        assert f"0x{STREAM_ID:016X}  AVB (AAF)  INT32/48000Hz/2ch  VLAN 2 PCP 3" in txt
        assert f"{N_AAF:,} pkts, loss 0" in txt
        assert "gPTP (L2)   : not present" in txt

    def test_empty_capture_says_none_instead_of_crashing(self, tmp_path):
        path = str(tmp_path / "empty.pcap")
        write_pcap(path, [])
        a = PcapAnalyzer(path)
        a.run()
        txt = render_inventory_txt(build_inventory(a, path))
        assert "0 packets" in txt and "Duration   : -" in txt
        # 空になるのは Protocols / Devices / Audio Streams / Notes の 4 セクション（見出しの次の行が "  none"）
        lines = txt.splitlines()
        for section in ("[Protocols]", "[Devices]", "[Audio Streams]", "[Notes]"):
            i = next(n for n, line in enumerate(lines) if line.startswith(section))
            assert lines[i + 1] == "  none", section

    def test_control_characters_from_the_wire_are_removed(self):
        assert clean("Dev\x1b[31mice\r\nX") == "Dev?[31mice??X"


def run_cli(cwd, *args):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", NO_COLOR="1")
    return subprocess.run([sys.executable, os.path.join(ROOT, "aoip_scope.py"), "analyze", *args],
                          cwd=str(cwd), capture_output=True, text=True, env=env, timeout=60,
                          encoding="utf-8", errors="replace")


class TestCli:
    def test_default_file_name_and_no_unrequested_wav(self, capture, tmp_path):
        path, _ = capture
        out = tmp_path / "run"
        out.mkdir()
        r = run_cli(out, path, "--inventory")
        assert r.returncode == 0, r.stderr
        written = out / "mix_inventory.txt"
        assert written.exists()
        assert "[Audio Streams]" in written.read_text(encoding="utf-8")
        assert not list(out.glob("*.wav"))                         # --inventory だけなら WAV は作らない

    def test_explicit_path_and_unwritable_path(self, capture, tmp_path):
        path, _ = capture
        r = run_cli(tmp_path, path, "--inventory", "inv.txt")
        assert r.returncode == 0, r.stderr
        assert (tmp_path / "inv.txt").exists()
        r = run_cli(tmp_path, path, "--inventory", str(tmp_path / "no_such_dir" / "inv.txt"))
        assert r.returncode == 0
        assert "Could not write the inventory" in r.stdout


class TestEdgeCases:
    def test_8023_length_field_frames_are_grouped_as_llc(self):
        c = TrafficCensus()
        stp = bytes.fromhex("0180c2000000") + OTHER_MAC + struct.pack(">H", 0x0027) + bytes(39)
        c.add(1.0, stp)
        c.add(2.0, bytes.fromhex("0180c2000000") + OTHER_MAC + struct.pack(">H", 0x0030) + bytes(48))
        from backend.engine.traffic_census import LLC_8023
        assert c.ethertypes == {LLC_8023: 2}

    def test_timestamps_near_1970_render_in_utc_on_any_os(self, tmp_path):
        # Windows はエポック直後の時刻をローカル変換できない。テスト用 PCAP によくある時刻でも落ちないこと
        path = str(tmp_path / "epoch.pcap")
        write_pcap(path, [(1.0, arp_frame(OTHER_MAC))])
        a = PcapAnalyzer(path)
        a.run()
        txt = render_inventory_txt(build_inventory(a, path))
        assert "1970-01-01" in txt


def fragment_frame(src_mac, frag_offset_units, payload):
    """2つ目以降の IPv4 断片（UDP ヘッダを含まない）。先頭 4 バイトは PTP のポート番号に見える値にしておく。"""
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, frag_offset_units & 0x1FFF, 64, 17, 0,
                     bytes([192, 0, 2, 30]), bytes([224, 0, 1, 129])) + payload
    return bytes.fromhex("01005e000181") + src_mac + struct.pack(">H", 0x0800) + ip


class TestAuditFindings:
    def test_non_first_fragment_is_not_classified_as_udp(self, tmp_path):
        path = str(tmp_path / "frag.pcap")
        write_pcap(path, [(T0, fragment_frame(OTHER_MAC, 100, struct.pack(">HH", 319, 319) + bytes(20)))])
        a = PcapAnalyzer(path)
        a.run()
        inv = build_inventory(a, path)
        assert inv["udp_kinds"] == []
        assert inv["clock"]["ptp"] is None                          # 断片のせいで PTP ありと表示しない
        assert any("fragment" in n for n in inv["notes"])

    def test_non_ethernet_link_type_gives_totals_only(self, tmp_path):
        path = str(tmp_path / "rawip.pcap")
        raw = ipv4_udp_frame(OTHER_MAC, "192.0.2.20", "224.0.0.251", 5353, 5353)[14:]   # Ethernet ヘッダを外す
        with open(path, "wb") as f:
            w = dpkt.pcap.Writer(f, linktype=101)                   # LINKTYPE_RAW
            for n in range(3):
                w.writepkt(raw, T0 + n)
        a = PcapAnalyzer(path)
        a.run()
        inv = build_inventory(a, path)
        assert inv["capture"]["packets"] == 3
        assert inv["ethertypes"] == [] and inv["devices"] == []     # 架空の MAC や EtherType を作らない
        assert any("Link type 101 is not Ethernet" in n for n in inv["notes"])

    def test_truncated_capture_is_reported(self, tmp_path):
        path = str(tmp_path / "cut.pcap")
        write_pcap(path, [(T0 + n, arp_frame(OTHER_MAC)) for n in range(3)])
        with open(path, "r+b") as f:
            f.truncate(os.path.getsize(path) - 5)                   # 最後のパケットの途中で切る
        a = PcapAnalyzer(path)
        a.run()
        inv = build_inventory(a, path)
        assert inv["capture"]["packets"] == 2
        assert any("could not be read to the end" in n for n in inv["notes"])

    def test_double_tag_and_qinq_are_named(self):
        c = TrafficCensus()
        c.add(1.0, b"\x01" * 6 + OTHER_MAC + struct.pack(">HH", 0x88A8, 10) + struct.pack(">H", 0x0800) + bytes(20))
        c.add(2.0, b"\x01" * 6 + OTHER_MAC + struct.pack(">HHH", 0x8100, 10, 0x8100) + bytes(20))
        from backend.engine.traffic_census import ETHERTYPE_NAMES
        assert set(c.ethertypes) == {0x88A8, 0x8100}
        assert "QinQ" in ETHERTYPE_NAMES[0x88A8] and "double tag" in ETHERTYPE_NAMES[0x8100]

    def test_bidi_and_line_separators_are_removed(self):
        assert clean("A\u202eB\u2028C\u2066D") == "A?B?C?D"

    def test_unusable_ans_is_not_described_as_providing_names(self, capture, tmp_path):
        path, _ = capture
        bad = tmp_path / "bad.ans"
        bad.write_bytes(b"{}")
        r = run_cli(tmp_path, path, "--inventory", "inv.txt", "--ans", str(bad))
        txt = (tmp_path / "inv.txt").read_text(encoding="utf-8")
        assert "bad.ans could not be used" in txt
        assert "marked 'reported by'" not in txt

    def test_refuses_to_overwrite_the_input_capture(self, capture, tmp_path):
        path, _ = capture
        before = open(path, "rb").read()
        r = run_cli(tmp_path, path, "--inventory", path)
        assert "Refusing to write the inventory over the input file" in r.stdout
        assert open(path, "rb").read() == before

    def test_inventory_with_extraction_args_still_extracts(self, capture, tmp_path):
        path, _ = capture
        r = run_cli(tmp_path, path, "--inventory", "inv.txt", "--out", "a.wav")
        assert r.returncode == 0, r.stderr
        assert (tmp_path / "inv.txt").exists() and (tmp_path / "a.wav").exists()

    def test_inventory_alone_does_not_ask_for_ssrc_with_many_streams(self, tmp_path):
        frames = []
        for n in range(10):
            for sid in (STREAM_ID, STREAM_ID + 1):
                frames.append((T0 + n * 0.000125,
                               make_frame(make_aaf_header(n, n * 125_000, bytes(6 * 2 * 4), stream_id=sid))))
        path = str(tmp_path / "two.pcap")
        write_pcap(path, frames)
        r = run_cli(tmp_path, path, "--inventory", "inv.txt")
        assert "Multiple streams found" not in r.stdout
        assert not list(tmp_path.glob("*.wav"))

    def test_short_tagged_frame_is_too_short_not_double_tag(self):
        c = TrafficCensus()
        c.add(1.0, b"\x01" * 6 + OTHER_MAC + struct.pack(">HH", 0x8100, 2))   # 16 バイト: 内側の EtherType が無い
        assert c.ethertypes == {} and c.too_short == 1


def rtp_frame(seq):
    """最小限の RTP (L24, PT 97) を載せた UDP フレーム。"""
    rtp = struct.pack(">BBHII", 0x80, 97, seq, seq * 48, 0x11223344) + bytes(6 * 2 * 3)
    return ipv4_udp_frame(OTHER_MAC, "192.0.2.40", "239.69.0.1", 5004, 5004, payload=rtp)


class TestFollowUpFixes:
    def test_big_endian_pcap_is_read_correctly(self, tmp_path):
        # 古い形式 pcap のビッグエンディアン版を手で組み立てる（magic は 0xA1B2C3D4 をそのままの順で書く）
        frames = [arp_frame(OTHER_MAC) for _ in range(3)]
        path = tmp_path / "be.pcap"
        data = struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        for n, fr in enumerate(frames):
            data += struct.pack(">IIII", 1_700_000_000 + n, 250_000, len(fr), len(fr)) + fr
        path.write_bytes(data)
        a = PcapAnalyzer(str(path))
        a.run()
        inv = build_inventory(a, str(path))
        assert a.read_error is None
        assert inv["capture"]["packets"] == 3
        assert inv["capture"]["start_unix"] == pytest.approx(1_700_000_000.25)
        assert counts(inv["ethertypes"]) == {"0x0806": 3}

    def test_unknown_magic_is_reported_not_guessed(self, tmp_path):
        path = tmp_path / "not_a_capture.pcap"
        path.write_bytes(b"NOT A CAPTURE FILE" * 4)
        a = PcapAnalyzer(str(path))
        a.run()
        assert "unknown magic" in a.read_error
        assert a.census.packets == 0

    def test_rtp_errors_are_counted_not_swallowed(self, tmp_path, monkeypatch):
        def boom(*args, **kwargs):
            raise RuntimeError("synthetic RTP failure")
        monkeypatch.setattr(PcapAnalyzer, "_analyze_packet_timing", boom)
        path = str(tmp_path / "rtp.pcap")
        write_pcap(path, [(T0 + n * 0.001, rtp_frame(n)) for n in range(4)])
        a = PcapAnalyzer(path)
        a.run()
        assert a.packet_errors == {"RTP: RuntimeError: synthetic RTP failure": 4}
        notes = build_inventory(a, path)["notes"]
        assert any("4 packet(s) could not be processed" in n for n in notes)


class TestTimestampBatching:
    def _capture(self, tmp_path, times):
        path = str(tmp_path / "ts.pcap")
        write_pcap(path, [(t, make_frame(make_aaf_header(n, n * 125_000, bytes(6 * 2 * 4))))
                          for n, t in enumerate(times)])
        a = PcapAnalyzer(path)
        a.run()
        return path, a

    def test_batched_capture_is_flagged_everywhere(self, tmp_path):
        from test_engine import batched_times
        path, a = self._capture(tmp_path, batched_times(400, 0.125, burst=40))
        tq = a.streams[STREAM_ID].stats["timestamp_quality"]
        assert tq["batched"] is True
        notes = build_inventory(a, path)["notes"]
        assert any("timestamps arrive in bursts" in n for n in notes)

    def test_even_capture_is_not_flagged(self, tmp_path):
        path, a = self._capture(tmp_path, [T0 + n * 0.000125 for n in range(400)])
        assert a.streams[STREAM_ID].stats["timestamp_quality"]["batched"] is False
        assert not any("arrive in bursts" in n for n in build_inventory(a, path)["notes"])

    def test_console_marks_jitter_and_report_has_the_verdict(self, tmp_path):
        import io
        import json
        from rich.console import Console
        from backend.ui.console_manager import ConsoleManager
        from backend.engine.report_generator import ReportGenerator
        from test_engine import batched_times
        path, a = self._capture(tmp_path, batched_times(400, 0.125, burst=40))
        ui = ConsoleManager()
        buf = io.StringIO()
        ui.console = Console(file=buf, width=250, color_system=None)
        ui.show_stream_table(a)
        out = buf.getvalue()
        assert "Jitter values marked *" in out
        name = ReportGenerator.generate(a, output_dir=str(tmp_path))
        stats = json.loads((tmp_path / name).read_text(encoding="utf-8"))["streams"][f"0x{STREAM_ID:08X}"]["stats"]
        assert stats["timestamp_quality"]["batched"] is True
