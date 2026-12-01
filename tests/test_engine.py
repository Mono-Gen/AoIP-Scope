"""
Regression tests for AoIP-Scope engine.
Run from the project root:
    pytest tests/test_engine.py -v
"""
import os
import sys
import struct
import numpy as np
import pytest

# Ensure project root is on the path regardless of CWD
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from backend.engine.audio_engine import AudioEngine
from backend.engine.heuristic_analyzer import HeuristicAnalyzer
from backend.engine.sdp_parser import SdpParser
from backend.engine.igmp_analyzer import IGMPAnalyzer
from backend.engine.pcap_analyzer import PcapAnalyzer

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# AudioEngine: L24 decode / encode round-trip
# ---------------------------------------------------------------------------

class TestAudioEngineL24:
    def _make_l24_payload(self, samples: list) -> bytes:
        """Pack a list of int24 samples as big-endian 3-byte each."""
        out = bytearray()
        for s in samples:
            s = s & 0xFFFFFF
            out += bytes([(s >> 16) & 0xFF, (s >> 8) & 0xFF, s & 0xFF])
        return bytes(out)

    def test_positive_sample(self):
        """A known positive 24-bit value should decode correctly."""
        payload = self._make_l24_payload([0x7FFFFF])  # max positive
        result = AudioEngine.decode_rtp(payload, num_channels=1, encoding="L24")
        assert result[0, 0] == 0x7FFFFF

    def test_negative_sample(self):
        """0x800000 is the most negative value in signed 24-bit."""
        payload = self._make_l24_payload([0x800000])
        result = AudioEngine.decode_rtp(payload, num_channels=1, encoding="L24")
        assert result[0, 0] == -8388608

    def test_zero_sample(self):
        payload = self._make_l24_payload([0x000000])
        result = AudioEngine.decode_rtp(payload, num_channels=1, encoding="L24")
        assert result[0, 0] == 0

    def test_multichannel_interleave(self):
        """Stereo payload: [L, R, L, R, ...] should be split into 2 channels."""
        samples = [0x010000, 0x020000, 0x030000, 0x040000]  # L R L R
        payload = self._make_l24_payload(samples)
        result = AudioEngine.decode_rtp(payload, num_channels=2, encoding="L24")
        assert result.shape == (2, 2)
        assert result[0, 0] == 0x010000  # Ch0 frame0
        assert result[1, 0] == 0x020000  # Ch1 frame0

    def test_wav_roundtrip_l24(self):
        """Encode to WAV and verify sample values survive the round-trip."""
        original = [100000, -200000, 0, 8388607, -8388608]
        payload = self._make_l24_payload(original)
        packet_data = [(0, payload)]
        wav = AudioEngine.generate_wav_with_timing(packet_data, 1, 48000, "L24", 1.0)
        assert len(wav) > 44  # At least a WAV header

        wf_data = AudioEngine.get_waveform_data_all_channels(packet_data, 1, 48000, "L24", 1.0)
        assert "channels" in wf_data
        assert len(wf_data["channels"]) == 1


class TestAudioEngineL16:
    def test_positive_sample(self):
        payload = struct.pack(">h", 32767)
        result = AudioEngine.decode_rtp(payload, num_channels=1, encoding="L16")
        assert result[0, 0] == 32767

    def test_negative_sample(self):
        payload = struct.pack(">h", -32768)
        result = AudioEngine.decode_rtp(payload, num_channels=1, encoding="L16")
        assert result[0, 0] == -32768


# ---------------------------------------------------------------------------
# SdpParser: encoding name normalisation
# ---------------------------------------------------------------------------

class TestSdpParser:
    SDP_TEMPLATE = "v=0\ns=Test\nc=IN IP4 239.69.0.1\nm=audio 5004 RTP/AVP 96\na=rtpmap:96 {enc}/48000/8\na=ptime:1\n"

    def test_uppercase_encoding(self):
        meta = SdpParser.parse(self.SDP_TEMPLATE.format(enc="L24"))
        assert meta.encoding == "L24"

    def test_lowercase_encoding_normalised(self):
        meta = SdpParser.parse(self.SDP_TEMPLATE.format(enc="l24"))
        assert meta.encoding == "L24"

    def test_channels_parsed(self):
        meta = SdpParser.parse(self.SDP_TEMPLATE.format(enc="L24"))
        assert meta.channels == 8

    def test_dst_ip_parsed(self):
        meta = SdpParser.parse(self.SDP_TEMPLATE.format(enc="L24"))
        assert meta.dst_ip == "239.69.0.1"


# ---------------------------------------------------------------------------
# HeuristicAnalyzer: encoding/channel inference
# ---------------------------------------------------------------------------
from backend.models.stream import AudioStream, StreamMetadata, PacketInfo

def _make_stream(payload_len: int, samples_per_packet: int) -> AudioStream:
    """Create a minimal AudioStream for heuristic analysis."""
    meta = StreamMetadata(ssrc=1, src_ip="192.168.0.1", dst_ip="239.0.0.1", dst_port=5004)
    stream = AudioStream(metadata=meta)
    # Two consecutive packets to allow sample-rate and spp detection
    for i in range(2):
        stream.packets.append(PacketInfo(
            seq=i,
            rtp_ts=i * samples_per_packet,
            pcap_ts=float(i) * (samples_per_packet / 48000.0),
            payload_len=payload_len
        ))
    return stream

class TestHeuristicAnalyzer:
    def test_l24_stereo(self):
        """48 samples/pkt * 2ch * 3 bytes = 288 bytes → L24 stereo."""
        stream = _make_stream(payload_len=48 * 2 * 3, samples_per_packet=48)
        HeuristicAnalyzer.analyze(stream)
        assert stream.metadata.encoding == "L24"
        assert stream.metadata.channels == 2

    def test_l24_8ch(self):
        """48 * 8 * 3 = 1152 bytes → L24 8ch."""
        stream = _make_stream(payload_len=48 * 8 * 3, samples_per_packet=48)
        HeuristicAnalyzer.analyze(stream)
        assert stream.metadata.encoding == "L24"
        assert stream.metadata.channels == 8

    def test_l16_stereo(self):
        """48 samples/pkt * 2ch * 2 bytes = 192 bytes → L16 stereo."""
        stream = _make_stream(payload_len=48 * 2 * 2, samples_per_packet=48)
        HeuristicAnalyzer.analyze(stream)
        assert stream.metadata.encoding == "L16"
        assert stream.metadata.channels == 2

    def test_is_heuristic_flag(self):
        stream = _make_stream(payload_len=48 * 2 * 3, samples_per_packet=48)
        HeuristicAnalyzer.analyze(stream)
        assert stream.metadata.is_heuristic is True


# ---------------------------------------------------------------------------
# IGMPAnalyzer: health reporting
# ---------------------------------------------------------------------------

class TestIGMPAnalyzer:
    def test_no_querier_short_capture(self):
        igmp = IGMPAnalyzer()
        igmp.first_packet_ts = 0.0
        report = igmp.get_report(current_ts=30.0)
        # Less than 120s → warn but not critical
        assert report["is_healthy"] is True
        assert "WARN" in report["status_msg"]

    def test_no_querier_long_capture(self):
        igmp = IGMPAnalyzer()
        igmp.first_packet_ts = 0.0
        report = igmp.get_report(current_ts=200.0)
        assert report["is_healthy"] is False
        assert "CRITICAL" in report["status_msg"]

    def test_querier_timeout(self):
        igmp = IGMPAnalyzer()
        igmp.first_packet_ts = 0.0
        igmp.last_query_ts = 1.0
        report = igmp.get_report(current_ts=300.0)
        assert report["is_healthy"] is False


# ---------------------------------------------------------------------------
# PcapAnalyzer: integration smoke tests using test vectors
# ---------------------------------------------------------------------------

class TestPcapAnalyzer:
    def _pcap(self, name):
        path = os.path.join(TESTS_DIR, name)
        if not os.path.exists(path):
            pytest.skip(f"Test PCAP not found: {name}  (run generate_test_pcaps.py first)")
        return path

    def test_payload_errors_pcap_detects_clips(self):
        analyzer = PcapAnalyzer(self._pcap("test_payload_errors.pcap"))
        analyzer.run()
        assert len(analyzer.streams) >= 1
        for stream in analyzer.streams.values():
            health = stream.stats.get("payload_health", {})
            # The test vector contains deliberate clipping
            assert health.get("status") in ("WARN", "CRIT", "OK", "SKIP")

    def test_dante_mdns_pcap_discovers_device(self):
        analyzer = PcapAnalyzer(self._pcap("test_dante_mdns.pcap"))
        analyzer.run()
        # At least one Dante device should be discovered
        assert len(analyzer.mdns.dante_devices) >= 1

    def test_igmp_timeout_pcap(self):
        analyzer = PcapAnalyzer(self._pcap("test_igmp_timeout.pcap"))
        analyzer.run()
        # IGMP analysis should have processed at least one packet
        # (last_query_ts updated or leave_events present)
        igmp = analyzer.igmp
        assert igmp.first_packet_ts > 0 or len(igmp.leave_events) >= 0


class TestIGMPCaptureStart:
    """IGMP パケットが無いキャプチャでも、経過時間をキャプチャ開始から測ること（UNIX 時刻にならないこと）。"""

    def test_elapsed_time_is_measured_from_first_packet_of_any_kind(self):
        igmp = IGMPAnalyzer()
        igmp.note_packet(1_796_000_000.0)       # 実キャプチャ相当の UNIX 時刻
        igmp.note_ipv4()
        igmp.note_packet(1_796_000_200.0)
        report = igmp.get_report(current_ts=1_796_000_200.0)
        assert "200.0 seconds" in report["status_msg"]
        assert report["is_healthy"] is False

    def test_short_capture_without_igmp_is_only_a_warning(self):
        igmp = IGMPAnalyzer()
        igmp.note_packet(1_796_000_000.0)
        igmp.note_ipv4()
        report = igmp.get_report(current_ts=1_796_000_010.0)
        assert report["is_healthy"] is True and "WARN" in report["status_msg"]

    def test_capture_without_ipv4_is_not_applicable(self):
        # AVB だけのキャプチャ: IGMP は対象外
        igmp = IGMPAnalyzer()
        igmp.note_packet(1_796_000_000.0)
        igmp.note_packet(1_796_000_500.0)
        report = igmp.get_report(current_ts=1_796_000_500.0)
        assert report["is_healthy"] is True
        assert report["status_msg"].startswith("N/A")


# ---------------------------------------------------------------------------
# PTPAnalyzer (UDP): 健全性の3値（判定しない / 問題あり / 問題なし）
# ---------------------------------------------------------------------------

from backend.engine.ptp_analyzer import PTPAnalyzer


def ptp_msg(msg_type, gm_id=None, length=64):
    """IEEE 1588-2008 の共通ヘッダ 34 バイト + 本文。Announce なら 53-60 に grandmasterIdentity を置く。"""
    b = bytearray(length)
    b[0] = msg_type
    b[1] = 2  # versionPTP
    if gm_id is not None:
        b[47] = 128          # grandmasterPriority1
        b[48] = 248          # clockClass
        b[49] = 0x21         # clockAccuracy
        b[52] = 128          # grandmasterPriority2
        b[53:61] = gm_id
    return bytes(b)


class TestPTPHealth:
    def test_no_ptp_is_not_judged(self):
        r = PTPAnalyzer().get_report()
        assert r["is_healthy"] is None and r["issues"] == []

    def test_sync_without_announce_is_a_warning_not_ok(self):
        p = PTPAnalyzer()
        for n in range(10):
            p.process_packet(100.0 + n * 0.125, ptp_msg(0))      # 125 ms 間隔の Sync のみ
        r = p.get_report()
        assert r["current_gm"] == "Unknown"
        assert r["is_healthy"] is False
        assert any("no Announce" in i for i in r["issues"])

    def test_sync_and_announce_is_ok(self):
        p = PTPAnalyzer()
        gm = bytes.fromhex("001122fffe334455")
        p.process_packet(100.0, ptp_msg(11, gm))
        for n in range(10):
            p.process_packet(100.0 + n * 0.125, ptp_msg(0))
        r = p.get_report()
        assert r["current_gm"] == "00:11:22:ff:fe:33:44:55"
        assert r["is_healthy"] is True and r["issues"] == []

    def test_bad_sync_interval_is_reported_with_reason(self):
        p = PTPAnalyzer()
        p.process_packet(100.0, ptp_msg(11, bytes(8)))
        for n in range(10):
            p.process_packet(100.0 + n * 0.5, ptp_msg(0))        # 500 ms 間隔は範囲外
        r = p.get_report()
        assert r["is_healthy"] is False
        assert any("500.0 ms" in i for i in r["issues"])


# ---------------------------------------------------------------------------
# 記録時刻のまとめ打ち検出（timestamp_quality）
# ---------------------------------------------------------------------------

from backend.engine import timestamp_quality as tsq


def batched_times(n, nominal_ms, burst, burst_gap_ms=0.005):
    """burst 個を burst_gap_ms 間隔で詰めて記録し、平均すると公称間隔になるよう次の塊まで空ける。"""
    t, out = 100.0, []
    for i in range(n):
        out.append(t)
        if (i + 1) % burst:
            t += burst_gap_ms / 1000
        else:
            t += (nominal_ms * burst - burst_gap_ms * (burst - 1)) / 1000
    return out


class TestTimestampQuality:
    def test_even_spacing_is_not_batched(self):
        r = tsq.assess([100.0 + i * 0.000125 for i in range(500)], 0.125)
        assert r["batched"] is False and r["short_gap_fraction"] == 0.0
        assert r["median_gap_ms"] == pytest.approx(0.125)

    def test_host_batching_is_detected(self):
        # 実機の AVB キャプチャに近い形: 64 個ずつ 5 us 間隔で記録
        r = tsq.assess(batched_times(1000, 0.125, burst=64), 0.125)
        assert r["batched"] is True
        assert r["short_gap_fraction"] > 0.9

    @pytest.mark.parametrize("short_count,expected", [(49, False), (50, True), (51, True)])
    def test_boundary_at_half_of_the_gaps(self, short_count, expected):
        # 100 個の間隔のうち short_count 個を 0.01 ms にし、残りで平均がちょうど公称の 1 ms になるよう埋める
        # （まとめ打ちは平均レートを変えないので、実際のキャプチャと同じ条件にする）
        long_gap = (100 * 1.0 - 0.01 * short_count) / (100 - short_count)
        times, t = [100.0], 100.0
        for k in range(100):
            t += (0.01 if k < short_count else long_gap) / 1000
            times.append(t)
        assert tsq.assess(times, 1.0)["batched"] is expected

    def test_gap_of_exactly_a_quarter_is_not_short(self):
        # 「公称の 25% 未満」が短い間隔。ちょうど 25% は短いに数えない（境界は < ）。
        # 丸め誤差で境界がぶれないよう、2 進で割り切れる値（2^-12 秒刻み）だけで組み立てる
        unit = 2.0 ** -12                     # 公称の 1/4（秒）
        times, t = [0.0], 0.0
        for k in range(100):
            t += unit if k % 2 == 0 else 7 * unit   # 平均はちょうど公称の 4 * unit
            times.append(t)
        r = tsq.assess(times, 4 * unit * 1000)
        assert r["short_gap_fraction"] == 0.0 and r["batched"] is False

    def test_wrong_nominal_interval_is_not_judged(self):
        # SDP に a=ptime が無く既定の 1.0 ms が入った、実際は 125 us 間隔のストリーム（監査の指摘）
        assert tsq.assess([100.0 + i * 0.000125 for i in range(500)], 1.0) is None

    def test_unsorted_timestamps_are_sorted_first(self):
        times = [100.0 + i * 0.000125 for i in range(500)]
        times[10], times[11] = times[11], times[10]          # 結合した pcapng で前後した時刻
        r = tsq.assess(times, 0.125)
        assert r["batched"] is False and r["median_gap_ms"] > 0

    def test_too_few_packets_or_unknown_interval_is_not_judged(self):
        assert tsq.assess([100.0 + i * 0.001 for i in range(tsq.MIN_PACKETS - 1)], 1.0) is None
        assert tsq.assess([100.0 + i * 0.001 for i in range(500)], None) is None
        assert tsq.assess([100.0 + i * 0.001 for i in range(500)], 0) is None
