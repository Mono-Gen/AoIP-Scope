"""
gPTP (IEEE 802.1AS, EtherType 0x88F7) 解析のテスト。
フレームは IEEE 1588 / 802.1AS の共通ヘッダと Announce 本体のフィールド配置から組み立て、
期待値は組み立てに使った値から決める（解析結果の出力を写さない）。

Run from the project root:
    pytest tests/test_gptp.py -v
"""
import io
import json
import os
import struct
import sys

import pytest
from rich.console import Console

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
for p in (ROOT, TESTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from backend.engine.ptp_analyzer import GPTPAnalyzer, gptp_l2_header_len
from backend.engine.pcap_analyzer import PcapAnalyzer
from backend.engine.inventory import build_inventory, render_inventory_txt
from backend.engine.report_generator import ReportGenerator
from backend.ui.console_manager import ConsoleManager
from test_avtp import write_pcap

# 802.1AS のメッセージは宛先 01-80-C2-00-00-0E（リンクローカル）に送られる
GPTP_DST = bytes.fromhex("0180c200000e")
SRC_MAC = bytes.fromhex("0211223344bb")
CLOCK_A = bytes.fromhex("3cc0c6fffe000001")
CLOCK_B = bytes.fromhex("3cc0c6fffe000002")
T0 = 1_700_000_000.0

# messageType（IEEE 1588 Table 36）
SYNC, PDELAY_REQ, FOLLOW_UP, ANNOUNCE = 0x0, 0x2, 0x8, 0xB


def ptp_header(msg_type, msg_len, clock_id=CLOCK_A, port=1, seq=0, log_interval=-3,
               domain=0, sdo_id=1, version=2, flags0=0x00):
    """34 バイトの PTP 共通ヘッダ（IEEE 1588-2019 13.3 / 802.1AS-2020 10.6.2 / 11.4.2）。"""
    return (bytes([(sdo_id << 4) | msg_type, version])
            + struct.pack(">H", msg_len)
            + bytes([domain, 0])                 # domainNumber, minorSdoId
            + bytes([flags0, 0x08])              # flagField（第 2 オクテットの 0x08 = ptpTimescale）
            + bytes(8)                           # correctionField
            + bytes(4)                           # messageTypeSpecific
            + clock_id + struct.pack(">H", port)  # sourcePortIdentity
            + struct.pack(">H", seq)
            + bytes([0])                         # controlField
            + struct.pack(">b", log_interval))


def sync_msg(two_step=True, **kw):
    # 802.1AS の 2 ステップ Sync: ヘッダ + reserved 10 バイト = 44 バイト
    return ptp_header(SYNC, 44, flags0=0x02 if two_step else 0x00, **kw) + bytes(10)


def follow_up_msg(**kw):
    # ヘッダ 34 + preciseOriginTimestamp 10 + Follow_Up 情報 TLV 32 = 76 バイト
    return ptp_header(FOLLOW_UP, 76, **kw) + bytes(10) + bytes(32)


def announce_msg(gm_id, priority1=246, clock_class=248, accuracy=0x20, oslv=0x436A,
                 priority2=248, steps_removed=0, time_source=0xA0, path=(), **kw):
    # 本体: originTimestamp(10) currentUtcOffset(2) reserved(1) priority1(1) clockQuality(4)
    #       priority2(1) grandmasterIdentity(8) stepsRemoved(2) timeSource(1)、続けて path trace TLV
    tlv = struct.pack(">HH", 0x0008, 8 * len(path)) + b"".join(path)
    body = (bytes(10) + struct.pack(">h", 37) + bytes(1)
            + bytes([priority1, clock_class, accuracy]) + struct.pack(">H", oslv)
            + bytes([priority2]) + gm_id + struct.pack(">H", steps_removed) + bytes([time_source]))
    return ptp_header(ANNOUNCE, 34 + len(body) + len(tlv), log_interval=0, **kw) + body + tlv


def eth(msg, vlan=None, pad_to=60):
    """Ethernet フレーム化。最小フレーム長（FCS 除く 60 バイト）まで 0 で埋める。"""
    hdr = GPTP_DST + SRC_MAC
    if vlan is not None:
        hdr += struct.pack(">HH", 0x8100, vlan)
    frame = hdr + struct.pack(">H", 0x88F7) + msg
    return frame + bytes(max(0, pad_to - len(frame)))


def feed(analyzer, ts, msg):
    """ヘッダを除いたメッセージ（パディング込み）を渡す。"""
    frame = eth(msg)
    analyzer.process_packet(ts, frame[gptp_l2_header_len(frame):])


class TestHeaderDetection:
    def test_untagged_and_vlan_tagged(self):
        assert gptp_l2_header_len(eth(sync_msg())) == 14
        assert gptp_l2_header_len(eth(sync_msg(), vlan=2)) == 18

    def test_other_ethertypes_are_not_gptp(self):
        avtp = GPTP_DST + SRC_MAC + struct.pack(">H", 0x22F0) + bytes(46)
        assert gptp_l2_header_len(avtp) is None
        assert gptp_l2_header_len(b"\x00" * 13) is None


class TestAnnounce:
    def test_grandmaster_fields(self):
        a = GPTPAnalyzer()
        hop = bytes.fromhex("3cc0c6fffe0000aa")
        feed(a, T0, announce_msg(CLOCK_B, priority1=246, clock_class=248, accuracy=0x20, oslv=0x436A,
                                 priority2=247, steps_removed=1, time_source=0xA0, path=(CLOCK_B, hop)))
        r = a.get_report()
        assert r["current_gm"] == "3c:c0:c6:ff:fe:00:00:02"
        assert (r["gm_priority1"], r["gm_priority2"]) == (246, 247)
        assert r["gm_clock_class"] == 248
        assert r["gm_clock_accuracy"] == "0x20"
        assert r["gm_offset_scaled_log_variance"] == "0x436a"
        assert r["steps_removed"] == 1
        assert r["time_source"] == "0xa0"
        assert r["announce_sender"] == "3c:c0:c6:ff:fe:00:00:01/1"
        assert r["messages"] == {"Announce": 1}
        assert r["gm_changes_count"] == 0

    def test_gm_change_is_tracked_in_time_order(self):
        a = GPTPAnalyzer()
        feed(a, T0, announce_msg(CLOCK_A))
        feed(a, T0 + 1, announce_msg(CLOCK_A))
        feed(a, T0 + 2, announce_msg(CLOCK_B, clock_id=CLOCK_B))
        r = a.get_report()
        assert r["current_gm"] == CLOCK_B.hex(":")
        assert r["gm_changes_count"] == 1
        ch = r["gm_changes"][0]
        assert (ch["old"], ch["new"], ch["ts"]) == (CLOCK_A.hex(":"), CLOCK_B.hex(":"), T0 + 2)
        assert ch["sender"] == CLOCK_B.hex(":") + "/1"
        assert {g["gm"]: g["announces"] for g in r["gms_seen"]} == {CLOCK_A.hex(":"): 2, CLOCK_B.hex(":"): 1}

    def test_short_announce_is_malformed(self):
        a = GPTPAnalyzer()
        msg = announce_msg(CLOCK_A)
        short = bytearray(msg[:60])
        short[2:4] = struct.pack(">H", 60)    # messageLength も 60 にして本体が足りない Announce にする
        feed(a, T0, bytes(short))
        r = a.get_report()
        assert r["current_gm"] == "Unknown"
        assert r["malformed_frames"] == 1


class TestSyncInterval:
    def _sync_stream(self, a, times, log_interval=-3, follow_up=True):
        for i, t in enumerate(times):
            feed(a, t, sync_msg(seq=i, log_interval=log_interval))
            if follow_up:
                feed(a, t + 0.0005, follow_up_msg(seq=i, log_interval=log_interval))

    def test_regular_125ms(self):
        # logMessageInterval -3 -> 2^-3 s = 125 ms
        a = GPTPAnalyzer()
        feed(a, T0 - 0.5, announce_msg(CLOCK_A))
        self._sync_stream(a, [T0 + i * 0.125 for i in range(9)])
        r = a.get_report()
        s = r["sync_senders"][0]
        assert s["port"] == CLOCK_A.hex(":") + "/1"
        assert s["sync_count"] == 9 and s["follow_up_count"] == 9
        assert s["two_step"] is True
        assert s["nominal_interval_ms"] == 125.0
        assert s["avg_sync_interval_ms"] == pytest.approx(125.0, abs=1e-3)
        assert s["avg_follow_up_interval_ms"] == pytest.approx(125.0, abs=1e-3)
        assert s["within_tolerance_pct"] == 100.0
        assert r["avg_sync_interval_ms"] == pytest.approx(125.0, abs=1e-3)
        assert r["nominal_sync_interval_ms"] == 125.0
        assert r["health_issues"] == []
        assert r["is_healthy"] is True

    def test_irregular_interval_is_flagged(self):
        # 間隔 4 個のうち 2 個が 250 ms（125 ms の +100%）-> ±30% 内は 50% で 90% に届かない
        a = GPTPAnalyzer()
        feed(a, T0 - 0.5, announce_msg(CLOCK_A))
        self._sync_stream(a, [T0, T0 + 0.125, T0 + 0.375, T0 + 0.5, T0 + 0.75])
        r = a.get_report()
        assert r["sync_senders"][0]["within_tolerance_pct"] == 50.0
        assert r["is_healthy"] is False
        assert any("50.0%" in i for i in r["health_issues"])

    def test_tolerance_boundary(self):
        # 125 ms の ±30% = 87.5〜162.5 ms。160 ms は内側、170 ms は外側
        a = GPTPAnalyzer()
        self._sync_stream(a, [T0, T0 + 0.160, T0 + 0.330], follow_up=False)
        s = a.get_report()["sync_senders"][0]
        assert s["within_tolerance_pct"] == 50.0
        assert s["min_sync_interval_ms"] == pytest.approx(160.0, abs=1e-3)
        assert s["max_sync_interval_ms"] == pytest.approx(170.0, abs=1e-3)

    def test_two_step_without_follow_up_is_flagged(self):
        a = GPTPAnalyzer()
        feed(a, T0 - 0.5, announce_msg(CLOCK_A))
        self._sync_stream(a, [T0 + i * 0.125 for i in range(3)], follow_up=False)
        r = a.get_report()
        assert any("no Follow_Up" in i for i in r["health_issues"])

    def test_senders_are_measured_separately(self):
        # 2 つのポートが交互に Sync を出しても、それぞれの間隔は 125 ms のまま
        a = GPTPAnalyzer()
        for i in range(5):
            feed(a, T0 + i * 0.125, sync_msg(seq=i, port=1, two_step=False))
            feed(a, T0 + i * 0.125 + 0.05, sync_msg(seq=i, port=2, two_step=False))
        senders = a.get_report()["sync_senders"]
        assert len(senders) == 2
        assert all(s["avg_sync_interval_ms"] == pytest.approx(125.0, abs=1e-3) for s in senders)

    def test_no_announce_is_an_issue(self):
        a = GPTPAnalyzer()
        self._sync_stream(a, [T0 + i * 0.125 for i in range(3)])
        r = a.get_report()
        assert r["current_gm"] == "Unknown"
        assert any("no valid Announce" in i for i in r["health_issues"])
        assert r["is_healthy"] is False

    def test_only_short_announces_count_as_no_announce(self):
        # 短すぎて読めない Announce しか無ければ、Sync があっても GM 不明として WARNING
        a = GPTPAnalyzer()
        short = bytearray(announce_msg(CLOCK_A)[:60])
        short[2:4] = struct.pack(">H", 60)
        feed(a, T0, bytes(short))
        self._sync_stream(a, [T0 + i * 0.125 for i in range(3)])
        r = a.get_report()
        assert any("no valid Announce" in i for i in r["health_issues"])
        assert r["is_healthy"] is False

    def test_interval_change_uses_each_intervals_nominal(self):
        # 途中で logSyncInterval が -3 (125 ms) から -2 (250 ms) に変わっても、各間隔はその時の公称値と比べる
        a = GPTPAnalyzer()
        times = [T0, T0 + 0.125, T0 + 0.25]
        self._sync_stream(a, times, log_interval=-3, follow_up=False)
        later = [T0 + 0.5, T0 + 0.75, T0 + 1.0]
        for i, t in enumerate(later):
            feed(a, t, sync_msg(seq=10 + i, log_interval=-2, two_step=False))
        s = a.get_report()["sync_senders"][0]
        assert s["within_tolerance_pct"] == 100.0
        assert s["nominal_interval_ms"] == 250.0

    def test_pdelay_on_domain_0_does_not_count_as_second_domain(self):
        # 802.1AS-2020 では Pdelay は常に domainNumber 0。gPTP がドメイン 1 でも複数ドメイン扱いしない
        a = GPTPAnalyzer()
        feed(a, T0 - 0.5, announce_msg(CLOCK_A, domain=1))
        self._sync_stream(a, [T0 + i * 0.125 for i in range(3)])  # a: Announce は 1、Sync は 0 で混在
        b = GPTPAnalyzer()
        feed(b, T0 - 0.5, announce_msg(CLOCK_A, domain=1))
        for i in range(3):
            t = T0 + i * 0.125
            feed(b, t, sync_msg(seq=i, domain=1))
            feed(b, t + 0.0005, follow_up_msg(seq=i, domain=1))
            feed(b, t + 0.01, ptp_header(PDELAY_REQ, 54, log_interval=0, domain=0) + bytes(20))
        r = b.get_report()
        assert r["domain"] == 1
        assert r["health_issues"] == []
        assert r["is_healthy"] is True
        # Pdelay 以外でドメインが混ざっていれば指摘する
        ra = a.get_report()
        assert any("more than one domain" in i for i in ra["health_issues"])


class TestFrameValidation:
    def test_padding_is_ignored(self):
        # 44 バイトの Sync は 60 バイトまで埋められて届く。messageLength で読めること
        a = GPTPAnalyzer()
        feed(a, T0, sync_msg())
        r = a.get_report()
        assert r["messages"] == {"Sync": 1} and r["malformed_frames"] == 0

    def test_message_length_beyond_frame_is_malformed(self):
        a = GPTPAnalyzer()
        msg = bytearray(follow_up_msg())
        msg[2:4] = struct.pack(">H", 200)
        feed(a, T0, bytes(msg))
        r = a.get_report()
        assert r["malformed_frames"] == 1 and r["messages"] == {}

    def test_non_8021as_sdo_and_wrong_version(self):
        a = GPTPAnalyzer()
        feed(a, T0, sync_msg(sdo_id=0))       # 1588 既定プロファイルの L2 PTP
        feed(a, T0, sync_msg(version=1))      # PTPv1
        r = a.get_report()
        assert r["frames"] == 2
        assert r["non_gptp_frames"] == 1
        assert r["malformed_frames"] == 1
        assert r["messages"] == {}

    def test_only_undecodable_frames_is_an_issue(self):
        a = GPTPAnalyzer()
        feed(a, T0, sync_msg(sdo_id=0))
        r = a.get_report()
        assert r["current_gm"] == "Unknown"
        assert any("no 802.1AS message could be decoded" in i for i in r["health_issues"])
        assert r["is_healthy"] is False

    def test_no_frames_is_not_judged(self):
        assert GPTPAnalyzer().get_report()["is_healthy"] is None

    def test_pdelay_counted(self):
        a = GPTPAnalyzer()
        feed(a, T0, ptp_header(PDELAY_REQ, 54, log_interval=0) + bytes(20))
        assert a.get_report()["messages"] == {"Pdelay_Req": 1}


def _gptp_capture(path, vlan=None):
    """Announce 2 + Sync/Follow_Up 8 組 + Pdelay_Req 1 = 19 フレームのキャプチャ。"""
    frames = [(T0, eth(announce_msg(CLOCK_A, priority1=246, priority2=248), vlan=vlan)),
              (T0 + 1.0, eth(announce_msg(CLOCK_A, priority1=246, priority2=248), vlan=vlan))]
    for i in range(8):
        t = T0 + 0.01 + i * 0.125
        frames.append((t, eth(sync_msg(seq=i), vlan=vlan)))
        frames.append((t + 0.0005, eth(follow_up_msg(seq=i), vlan=vlan)))
    frames.append((T0 + 0.5, eth(ptp_header(PDELAY_REQ, 54, log_interval=0) + bytes(20), vlan=vlan)))
    frames.sort(key=lambda x: x[0])
    write_pcap(path, frames)
    a = PcapAnalyzer(str(path))
    a.run()
    return a


class TestEndToEnd:
    @pytest.mark.parametrize("vlan", [None, 2])
    def test_pcap_dispatch(self, tmp_path, vlan):
        a = _gptp_capture(tmp_path / "g.pcap", vlan)
        r = a.gptp.get_report()
        assert r["frames"] == 19
        assert r["messages"] == {"Announce": 2, "Follow_Up": 8, "Pdelay_Req": 1, "Sync": 8}
        assert r["current_gm"] == CLOCK_A.hex(":")
        assert r["is_healthy"] is True
        # UDP の PTP 側には何も入らない
        assert a.ptp.get_report()["messages"] == 0
        assert a.ptp.get_report()["current_gm"] == "Unknown"

    def test_json_report_keeps_gptp_separate(self, tmp_path):
        a = _gptp_capture(tmp_path / "g.pcap")
        name = ReportGenerator.generate(a, output_dir=str(tmp_path))
        with open(os.path.join(str(tmp_path), name), encoding="utf-8") as f:
            data = json.load(f)
        assert data["gptp_analysis"]["current_gm"] == CLOCK_A.hex(":")
        assert data["gptp_analysis"]["gm_priority1"] == 246
        assert data["gptp_analysis"]["avg_sync_interval_ms"] == pytest.approx(125.0, abs=1e-3)
        assert data["ptp_analysis"]["current_gm"] == "Unknown"
        assert data["ptp_analysis"]["messages"] == 0

    def test_inventory(self, tmp_path):
        path = tmp_path / "g.pcap"
        a = _gptp_capture(path)
        inv = build_inventory(a, str(path))
        assert inv["clock"]["gptp_frames"] == 19
        assert inv["clock"]["gptp"]["current_gm"] == CLOCK_A.hex(":")
        assert inv["clock"]["ptp"] is None
        txt = render_inventory_txt(inv)
        assert f"gPTP (L2)   : GM {CLOCK_A.hex(':')}, domain 0, GM changes 0, OK" in txt
        assert "priority1 246, priority2 248" in txt
        assert "8 Sync / 8 Follow_Up, avg interval 125.0 ms (nominal 125 ms)" in txt
        assert "not analyzed" not in txt
        assert "PTP (UDP)   : not present" in txt

    def test_console_shows_gptp_instead_of_unknown(self, tmp_path):
        a = _gptp_capture(tmp_path / "g.pcap")
        ui = ConsoleManager()
        buf = io.StringIO()
        ui.console = Console(file=buf, width=200, color_system=None)
        ui.show_stream_table(a)
        out = buf.getvalue()
        assert f"gPTP (802.1AS) Status: GM: {CLOCK_A.hex(':')}" in out
        assert "GM: Unknown" not in out
        assert "PTP Sync Status" not in out

    def test_console_without_any_ptp_keeps_udp_line(self, tmp_path):
        # PTP も gPTP も無いキャプチャでは、PTP の行を1つだけ出して「無い」と明示する（GM: Unknown / OK とは出さない）
        path = tmp_path / "empty.pcap"
        write_pcap(path, [(T0, GPTP_DST + SRC_MAC + struct.pack(">H", 0x0806) + bytes(46))])
        a = PcapAnalyzer(str(path))
        a.run()
        ui = ConsoleManager()
        buf = io.StringIO()
        ui.console = Console(file=buf, width=200, color_system=None)
        ui.show_stream_table(a)
        out = buf.getvalue()
        assert "PTP Sync Status: not present" in out
        assert "GM: Unknown" not in out
        assert "gPTP (802.1AS) Status" not in out
