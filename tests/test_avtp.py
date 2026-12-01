"""
Regression tests for Milan-AVB (IEEE 1722 AAF) support.
All frames are synthesized in-memory from the IEEE 1722-2016 AAF header layout,
so no capture file is needed. Expected values come from the spec / the generated
source samples, never from the decoder's own output.

Run from the project root:
    pytest tests/test_avtp.py -v
"""
import io
import os
import struct
import sys
import wave

import dpkt
import numpy as np
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from backend.engine.audio_engine import AudioEngine
from backend.engine.avtp_parser import AvtpParser
from backend.engine.pcap_analyzer import PcapAnalyzer

STREAM_ID = 0x0211223344550001
DST_MAC = bytes.fromhex("91e0f0009f4f")
SRC_MAC = bytes.fromhex("021122334455")

FMT_INT32, FMT_FLOAT32 = 0x02, 0x01
NSR_48K, NSR_96K = 0x5, 0x7


def make_aaf_header(seq, ts, payload, fmt=FMT_INT32, nsr=NSR_48K, channels=2, bit_depth=32,
                    sv=True, tv=True, subtype=0x02, stream_id=STREAM_ID):
    b1 = (0x80 if sv else 0) | (0x01 if tv else 0)
    return (struct.pack(">BBBB", subtype, b1, seq & 0xFF, 0) +
            struct.pack(">Q", stream_id) +
            struct.pack(">I", ts & 0xFFFFFFFF) +
            struct.pack(">BBBB", fmt, (nsr << 4) | ((channels >> 8) & 0x03), channels & 0xFF, bit_depth) +
            struct.pack(">HBB", len(payload), 0, 0) + payload)


def make_frame(avtp, vlan=2, pcp=3):
    eth = DST_MAC + SRC_MAC
    if vlan is not None:
        eth += struct.pack(">HH", 0x8100, (pcp << 13) | vlan)
    return eth + struct.pack(">H", 0x22F0) + avtp


def write_pcap(path, frames_with_ts):
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for ts, frame in frames_with_ts:
            w.writepkt(frame, ts)


def pack_int32_left_justified(samples_24):
    """24-bit sample values -> big-endian int32 with the audio left-justified (low 8 bits zero)."""
    return b"".join(struct.pack(">i", s << 8) for s in samples_24)


def read_wav(wav_bytes):
    with wave.open(io.BytesIO(wav_bytes), "rb") as w:
        return w.getnchannels(), w.getsampwidth(), w.getframerate(), w.getnframes(), w.readframes(w.getnframes())


def decode_wav24(raw, channels):
    b = np.frombuffer(raw, np.uint8).reshape(-1, 3).astype(np.int32)
    v = b[:, 0] | (b[:, 1] << 8) | (b[:, 2] << 16)
    v = np.where(v & 0x800000, v - 0x1000000, v)
    return v.reshape(-1, channels)


# ---------------------------------------------------------------------------
# AvtpParser
# ---------------------------------------------------------------------------

class TestAvtpParser:
    def test_header_fields(self):
        payload = bytes(8 * 4 * 12)
        pdu = make_aaf_header(seq=0xFE, ts=123456789, payload=payload, fmt=FMT_INT32,
                              nsr=NSR_96K, channels=8, bit_depth=24)
        p = AvtpParser.parse_aaf(pdu)
        assert p.stream_id == STREAM_ID
        assert p.seq == 0xFE
        assert p.avtp_timestamp == 123456789
        assert p.timestamp_valid
        assert (p.format, p.nsr, p.channels, p.bit_depth) == (FMT_INT32, NSR_96K, 8, 24)
        assert p.data_len == 384 and len(p.payload) == 384

    def test_channels_use_10_bits(self):
        pdu = make_aaf_header(0, 0, bytes(4 * 300), channels=300)
        assert AvtpParser.parse_aaf(pdu).channels == 300

    def test_ethernet_padding_is_not_payload(self):
        pdu = make_aaf_header(0, 0, bytes(8)) + b"\xAA" * 20  # trailing frame padding
        assert len(AvtpParser.parse_aaf(pdu).payload) == 8

    def test_rejects_other_subtype_and_invalid_sv(self):
        assert AvtpParser.parse_aaf(make_aaf_header(0, 0, bytes(8), subtype=0x04)) is None  # CRF
        assert AvtpParser.parse_aaf(make_aaf_header(0, 0, bytes(8), sv=False)) is None

    def test_rejects_truncated(self):
        pdu = make_aaf_header(0, 0, bytes(8))
        assert AvtpParser.parse_aaf(pdu[:-1]) is None
        assert AvtpParser.parse_aaf(pdu[:10]) is None

    def test_l2_header_len_and_vlan(self):
        tagged = make_frame(b"\x02" * 30, vlan=2, pcp=3)
        untagged = make_frame(b"\x02" * 30, vlan=None)
        assert AvtpParser.l2_header_len(tagged) == 18
        assert AvtpParser.vlan_info(tagged) == (2, 3)
        assert AvtpParser.l2_header_len(untagged) == 14
        assert AvtpParser.vlan_info(untagged) == (None, None)
        ip_frame = DST_MAC + SRC_MAC + struct.pack(">H", 0x0800) + b"\x45" * 30
        assert AvtpParser.l2_header_len(ip_frame) is None


# ---------------------------------------------------------------------------
# AudioEngine: INT32 decode / WAV
# ---------------------------------------------------------------------------

class TestAudioEngineInt32:
    def test_decode_sign_and_interleave(self):
        payload = struct.pack(">4i", 1, -1, 0x7FFFFFFF, -0x80000000)
        out = AudioEngine.decode_rtp(payload, 2, "INT32")
        assert out.shape == (2, 2)
        assert out[0].tolist() == [1, 0x7FFFFFFF]
        assert out[1].tolist() == [-1, -0x80000000]

    def test_left_justified_becomes_24bit_wav_losslessly(self):
        src = [100000, -200000, 0, 8388607, -8388608, 5]
        payload = pack_int32_left_justified(src)
        ch, width, rate, frames, raw = read_wav(
            AudioEngine.generate_wav_with_timing([(0, payload)], 1, 96000, "INT32", ptime=0.0625))
        assert (ch, width, rate, frames) == (1, 3, 96000, len(src))
        assert decode_wav24(raw, 1)[:, 0].tolist() == src

    def test_full_32bit_data_keeps_32bit_wav(self):
        src = [0x12345678, -0x12345679, 1]
        payload = struct.pack(">3i", *src)
        _, width, _, _, raw = read_wav(
            AudioEngine.generate_wav_with_timing([(0, payload)], 1, 48000, "INT32", ptime=0.0625))
        assert width == 4
        assert np.frombuffer(raw, "<i4").tolist() == src

    def test_l24_output_unchanged_after_vectorized_packing(self):
        """The vectorized 24-bit packer must match the original per-sample result."""
        src = [100000, -200000, 0, 8388607, -8388608]
        payload = b"".join(bytes([(s >> 16) & 0xFF, (s >> 8) & 0xFF, s & 0xFF]) for s in src)
        _, width, _, _, raw = read_wav(AudioEngine.generate_wav_with_timing([(0, payload)], 1, 48000, "L24"))
        assert width == 3 and decode_wav24(raw, 1)[:, 0].tolist() == src


# ---------------------------------------------------------------------------
# PcapAnalyzer: end-to-end on a synthesized AAF stream
# ---------------------------------------------------------------------------

N_PKTS = 600          # > 2 full wraps of the 8-bit sequence number
SAMPLES_PER_PKT = 6   # 48 kHz / 8000 pkt/s
INTERVAL_NS = 125_000
LOST = 300            # index of the packet removed from the capture


def build_stream(tmp_path, vlan=2, pcp=3, lost=LOST, ts0=0xFFFFFFFF - 1_000_000, **hdr):
    """2ch/48kHz INT32 stream; the AVTP timestamp starts just below 2**32 so it wraps mid-stream."""
    source = {}  # frame index -> list of (L, R) 24-bit values
    frames = []
    for i in range(N_PKTS):
        vals = [((i * SAMPLES_PER_PKT + k) * 997 % 1000000 - 500000) for k in range(SAMPLES_PER_PKT * 2)]
        source[i] = vals
        if i == lost:
            continue
        pdu = make_aaf_header(i, ts0 + i * INTERVAL_NS, pack_int32_left_justified(vals), **hdr)
        frames.append((100.0 + i * INTERVAL_NS / 1e9, make_frame(pdu, vlan=vlan, pcp=pcp)))
    path = str(tmp_path / "aaf.pcap")
    write_pcap(path, frames)
    return path, source


class TestPcapAnalyzerAvb:
    def test_stream_detected_with_format_from_header(self, tmp_path):
        path, _ = build_stream(tmp_path)
        a = PcapAnalyzer(path)
        a.run()
        assert list(a.streams.keys()) == [STREAM_ID]
        m = a.streams[STREAM_ID].metadata
        assert m.protocol == "AVB (AAF)"
        assert (m.encoding, m.sample_rate, m.channels, m.bit_depth) == ("INT32", 48000, 2, 32)
        assert m.ptime == pytest.approx(0.125)
        assert (m.vlan_id, m.pcp) == (2, 3)
        assert m.src_mac == "02:11:22:33:44:55" and m.dst_mac == "91:e0:f0:00:9f:4f"
        assert m.is_heuristic is False  # format must never be overwritten by the heuristic
        assert m.qos_compliant

    @pytest.mark.parametrize("lost", [255, 256, 300, 511])  # 255/511 and 256 sit right at the 8-bit wrap
    def test_loss_across_sequence_wrap_and_timestamp_wrap(self, tmp_path, lost):
        path, _ = build_stream(tmp_path, lost=lost)
        a = PcapAnalyzer(path)
        a.run()
        s = a.streams[STREAM_ID]
        assert len(s.packets) == N_PKTS - 1
        assert sum(e["count"] for e in s.error_log) == 1
        # Ideal arrival times + unwrapped AVTP timestamps -> no jitter. A missed 2**32 ns wrap would give seconds.
        assert s.stats["max_jitter"] < 1e-6
        # The gap must also be restored as silence in the WAV, even when the loss is at the wrap boundary.
        wav = AudioEngine.generate_wav_with_timing(a.load_payloads(STREAM_ID), 2, 48000, "INT32", ptime=0.125)
        assert read_wav(wav)[3] == N_PKTS * SAMPLES_PER_PKT

    def test_no_loss_reported_on_clean_stream(self, tmp_path):
        path, _ = build_stream(tmp_path, lost=-1)
        a = PcapAnalyzer(path)
        a.run()
        s = a.streams[STREAM_ID]
        assert len(s.packets) == N_PKTS and s.error_log == []

    def test_wav_restores_audio_and_fills_gap_with_silence(self, tmp_path):
        path, source = build_stream(tmp_path)
        a = PcapAnalyzer(path)
        a.run()
        wav = AudioEngine.generate_wav_with_timing(a.load_payloads(STREAM_ID), 2, 48000, "INT32", ptime=0.125)
        ch, width, rate, frames, raw = read_wav(wav)
        assert (ch, width, rate) == (2, 3, 48000)
        assert frames == N_PKTS * SAMPLES_PER_PKT  # lost packet is replaced by silence, keeping timing
        pcm = decode_wav24(raw, 2)
        for i in (0, 255, 256, 299, 301, 511, 512, N_PKTS - 1):
            got = pcm[i * SAMPLES_PER_PKT:(i + 1) * SAMPLES_PER_PKT].reshape(-1)
            expected = [0] * (SAMPLES_PER_PKT * 2) if i == LOST else source[i]
            assert got.tolist() == expected, f"packet {i}"

    def test_channel_selection(self, tmp_path):
        path, source = build_stream(tmp_path, lost=-1)
        a = PcapAnalyzer(path)
        a.run()
        wav = AudioEngine.generate_wav_with_timing(a.load_payloads(STREAM_ID), 2, 48000, "INT32",
                                                   ptime=0.125, solo_ch=1)
        ch, _, _, frames, raw = read_wav(wav)
        assert ch == 1 and frames == N_PKTS * SAMPLES_PER_PKT
        assert decode_wav24(raw, 1)[:SAMPLES_PER_PKT, 0].tolist() == source[0][1::2]

    def test_payload_health_runs_on_int32(self, tmp_path):
        path, _ = build_stream(tmp_path)
        a = PcapAnalyzer(path)
        a.run()
        ph = a.streams[STREAM_ID].stats["payload_health"]
        assert ph["status"] != "SKIP"
        assert ph["clip_events"] == []

    def test_untagged_stream_is_flagged(self, tmp_path):
        path, _ = build_stream(tmp_path, vlan=None)
        a = PcapAnalyzer(path)
        a.run()
        m = a.streams[STREAM_ID].metadata
        assert m.pcp is None and not m.qos_compliant

    def test_wrong_pcp_is_flagged(self, tmp_path):
        path, _ = build_stream(tmp_path, pcp=0)
        a = PcapAnalyzer(path)
        a.run()
        assert not a.streams[STREAM_ID].metadata.qos_compliant

    def test_unsupported_format_is_reported_not_decoded(self, tmp_path):
        path, _ = build_stream(tmp_path, fmt=FMT_FLOAT32)
        a = PcapAnalyzer(path)
        a.run()
        assert a.streams == {}
        assert STREAM_ID in a.avtp_skipped

    def test_crf_and_control_frames_do_not_create_streams(self, tmp_path):
        crf = make_frame(make_aaf_header(0, 0, bytes(8), subtype=0x04))
        adp = make_frame(make_aaf_header(0, 0, bytes(8), subtype=0xFA))
        path = str(tmp_path / "ctl.pcap")
        write_pcap(path, [(1.0, crf), (1.1, adp)])
        a = PcapAnalyzer(path)
        a.run()
        assert a.streams == {}


# ---------------------------------------------------------------------------
# Robustness: reorder, burst loss, sparse timestamps, malformed / changing headers
# ---------------------------------------------------------------------------

def build_custom(tmp_path, order, tv_every=1, ts0=0xFFFFFFFF - 1_000_000, **hdr):
    """Frames for packet indexes in `order` (index -> seq = index & 0xFF, ideal ts/arrival from the index)."""
    frames = []
    for i in order:
        vals = [((i * SAMPLES_PER_PKT + k) * 997 % 1000000 - 500000) for k in range(SAMPLES_PER_PKT * 2)]
        pdu = make_aaf_header(i, ts0 + i * INTERVAL_NS, pack_int32_left_justified(vals),
                              tv=(i % tv_every == 0), **hdr)
        frames.append((100.0 + i * INTERVAL_NS / 1e9, make_frame(pdu)))
    path = str(tmp_path / "custom.pcap")
    write_pcap(path, frames)
    a = PcapAnalyzer(path)
    a.run()
    return a


def wav_frames(a, ptime=0.125, channels=2):
    wav = AudioEngine.generate_wav_with_timing(a.load_payloads(STREAM_ID), channels, 48000, "INT32", ptime=ptime)
    return read_wav(wav)[3]


class TestAvbRobustness:
    @pytest.mark.parametrize("swap_at", [10, 255])  # 255/256 swap sits on the 8-bit wrap
    def test_reordered_packet_is_dropped_not_treated_as_huge_loss(self, tmp_path, swap_at):
        order = list(range(600))
        order[swap_at], order[swap_at + 1] = order[swap_at + 1], order[swap_at]
        a = build_custom(tmp_path, order)
        s = a.streams[STREAM_ID]
        assert len(s.packets) == 599                               # the late packet is dropped
        assert sum(e["count"] for e in s.error_log) == 1           # only the one-packet hole it leaves behind
        assert any(e["type"] == "OOO" for e in s.error_log)
        assert wav_frames(a) == 600 * SAMPLES_PER_PKT              # no runaway silence insertion

    def test_burst_loss_over_half_the_sequence_range_resynchronizes(self, tmp_path):
        order = list(range(50)) + list(range(250, 400))            # 200 packets lost
        a = build_custom(tmp_path, order)
        s = a.streams[STREAM_ID]
        assert s.packets[-1].seq == 399                            # tracking recovered and reached the end
        # 仕様上の正解: 届いた 200 パケットはすべて使われ、欠落は 50..249 の 200 個ちょうど
        assert len(s.packets) == 50 + 150
        assert sum(e["count"] for e in s.error_log) == 200
        assert not any(e["type"] == "OOO" for e in s.error_log)    # 再同期前に保留した分は遅着ではない
        assert wav_frames(a) == 400 * SAMPLES_PER_PKT

    @pytest.mark.parametrize("lost", [127, 128, 200, 239])
    def test_burst_loss_is_counted_exactly_up_to_239_packets(self, tmp_path, lost):
        # 再同期に要る 16 パケットの間に連番が一周しない範囲（欠落 + 16 <= 255）では、欠落数がそのまま数えられること
        order = list(range(30)) + list(range(30 + lost, 30 + lost + 100))
        s = build_custom(tmp_path, order).streams[STREAM_ID]
        assert len(s.packets) == 130
        assert sum(e["count"] for e in s.error_log) == lost

    def test_genuinely_late_packets_are_still_dropped_after_the_change(self, tmp_path):
        # 保留の仕組みが本物の遅着（少数）を前方ジャンプと取り違えないこと
        order = list(range(300))
        late = order.pop(100)
        order.insert(105, late)
        s = build_custom(tmp_path, order).streams[STREAM_ID]
        assert len(s.packets) == 299
        assert [e["type"] for e in s.error_log].count("OOO") == 1

    def test_truncated_packets_are_reported_not_silently_dropped(self, tmp_path):
        full = make_frame(make_aaf_header(0, 0, bytes(8 * SAMPLES_PER_PKT)))
        path = str(tmp_path / "snap.pcap")
        write_pcap(path, [(1.0, full[:60])])                        # snaplen 60 バイトで切れたキャプチャ
        a = PcapAnalyzer(path)
        a.run()
        assert a.streams == {}
        assert "truncated" in a.avtp_skipped[STREAM_ID]

    def test_truncated_packet_of_known_stream_is_counted(self, tmp_path):
        frames = [make_frame(make_aaf_header(i, i * INTERVAL_NS, bytes(8 * SAMPLES_PER_PKT))) for i in range(3)]
        frames[1] = frames[1][:60]
        path = str(tmp_path / "snap2.pcap")
        write_pcap(path, [(1.0 + i * 0.000125, f) for i, f in enumerate(frames)])
        a = PcapAnalyzer(path)
        a.run()
        s = a.streams[STREAM_ID]
        assert s.stats["avb_observed"]["snaplen_truncated_packets"] == 1
        assert sum(e["count"] for e in s.error_log) == 1

    def test_unexpected_exception_is_recorded_not_swallowed(self, tmp_path, monkeypatch):
        def boom(*a, **k):
            raise RuntimeError("synthetic failure")
        monkeypatch.setattr(PcapAnalyzer, "_analyze_packet_timing", boom)
        a = build_custom(tmp_path, list(range(5)))
        assert a.avtp_errors == {"RuntimeError: synthetic failure": 5}

    def test_sparse_timestamps_do_not_create_jitter(self, tmp_path):
        a = build_custom(tmp_path, list(range(600)), tv_every=4)   # avtp_timestamp valid on every 4th packet only
        s = a.streams[STREAM_ID]
        assert len(s.packets) == 600 and s.error_log == []
        assert s.stats["max_jitter"] < 1e-6

    def test_timestamp_unwrap_survives_loss_longer_than_one_wrap_distance_fraction(self, tmp_path):
        order = list(range(0, 100)) + list(range(180, 400))        # 80 packets (10 ms) lost across a ts wrap
        a = build_custom(tmp_path, order, ts0=0xFFFFFFFF - 5_000_000)
        assert a.streams[STREAM_ID].stats["max_jitter"] < 1e-6

    @pytest.mark.parametrize("payload,kwargs", [
        (bytes(7), {}),                       # not a whole number of 2ch INT32 frames
        (b"", {}),                            # zero length
        (bytes(8), {"bit_depth": 33}),        # deeper than the 32-bit container
        (bytes(8), {"bit_depth": 0}),
    ])
    def test_malformed_aaf_is_rejected(self, tmp_path, payload, kwargs):
        path = str(tmp_path / "bad.pcap")
        write_pcap(path, [(1.0, make_frame(make_aaf_header(0, 0, payload, **kwargs)))])
        a = PcapAnalyzer(path)
        a.run()
        assert a.streams == {}

    def test_format_change_mid_stream_is_ignored(self, tmp_path):
        good = [make_frame(make_aaf_header(i, i * INTERVAL_NS, bytes(SAMPLES_PER_PKT * 8))) for i in range(5)]
        other = [make_frame(make_aaf_header(i, i * INTERVAL_NS, bytes(SAMPLES_PER_PKT * 16), channels=4))
                 for i in range(5, 10)]
        path = str(tmp_path / "chg.pcap")
        write_pcap(path, [(1.0 + n * 0.000125, f) for n, f in enumerate(good + other)])
        a = PcapAnalyzer(path)
        a.run()
        s = a.streams[STREAM_ID]
        assert len(s.packets) == 5 and s.metadata.channels == 2

    def test_gap_fill_rounds_instead_of_truncating(self):
        """27 samples/packet at 48 kHz: 48000 * (0.5625/1000) is 26.999999999999996 in floating point."""
        payload = struct.pack(">27i", *([1 << 8] * 27))
        wav = AudioEngine.generate_wav_with_timing([(0, payload), (2, payload)], 1, 48000, "INT32", ptime=27 / 48000 * 1000)
        assert read_wav(wav)[3] == 27 * 3

    def test_stream_starting_with_invalid_timestamps_has_no_jitter_spike(self, tmp_path):
        """tv=0 for the first packets, then a first valid timestamp unrelated to the relative media clock."""
        frames = []
        for i in range(200):
            tv = i >= 3 and i % 4 == 3
            pdu = make_aaf_header(i, 3_000_000_000 + i * INTERVAL_NS, bytes(SAMPLES_PER_PKT * 8), tv=tv)
            frames.append((100.0 + i * INTERVAL_NS / 1e9, make_frame(pdu)))
        path = str(tmp_path / "late_tv.pcap")
        write_pcap(path, frames)
        a = PcapAnalyzer(path)
        a.run()
        assert a.streams[STREAM_ID].stats["max_jitter"] < 1e-6

    def test_duplicate_with_bogus_timestamp_does_not_move_timestamp_reference(self, tmp_path):
        frames = []
        for i in range(100):
            tv = i % 4 == 0
            pdu = make_aaf_header(i, i * INTERVAL_NS, bytes(SAMPLES_PER_PKT * 8), tv=tv)
            frames.append((100.0 + i * INTERVAL_NS / 1e9, make_frame(pdu)))
            if i == 40:  # same sequence number again, carrying a wildly different valid timestamp
                dup = make_aaf_header(i, i * INTERVAL_NS + 900_000_000, bytes(SAMPLES_PER_PKT * 8), tv=True)
                frames.append((100.0 + i * INTERVAL_NS / 1e9, make_frame(dup)))
        path = str(tmp_path / "dup.pcap")
        write_pcap(path, frames)
        a = PcapAnalyzer(path)
        a.run()
        s = a.streams[STREAM_ID]
        assert len(s.packets) == 100
        assert s.stats["max_jitter"] < 1e-6
