"""
Tests for the optional Hive .ans dump support (MessagePack decoder, snapshot parser, cross-check, report).
Dumps are synthesized in-memory with a tiny MessagePack *encoder* defined here; no real dump and no real
device data is used. Expected values come from the IEEE 1722.1 AAF format layout, worked out by hand.

Run from the project root:
    pytest tests/test_ans.py -v
"""
import json
import math
import os
import re
import struct
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from backend.engine import ans_parser
from backend.engine.ans_crosscheck import (CAVEAT, MATCH, MISMATCH, NOT_COMPARABLE, build_ans_context,
                                           cross_check, decode_aem_aaf_format, report_sections)
from backend.engine.ans_parser import AnsParseError, decode_msgpack, parse_ans
from backend.engine.pcap_analyzer import PcapAnalyzer
from backend.engine.report_generator import ReportGenerator

from test_avtp import (STREAM_ID, DST_MAC, build_stream, make_aaf_header, make_frame, write_pcap,
                       N_PKTS, SAMPLES_PER_PKT)


# ---------------------------------------------------------------------------
# Minimal MessagePack encoder (test helper)
# ---------------------------------------------------------------------------

def mp(obj) -> bytes:
    if obj is None:
        return b"\xc0"
    if obj is True:
        return b"\xc3"
    if obj is False:
        return b"\xc2"
    if isinstance(obj, int):
        if 0 <= obj <= 0x7F:
            return bytes([obj])
        if -32 <= obj < 0:
            return bytes([obj & 0xFF])
        if obj >= 0:
            for tag, n in ((0xCC, 1), (0xCD, 2), (0xCE, 4), (0xCF, 8)):
                if obj < 1 << (8 * n):
                    return bytes([tag]) + obj.to_bytes(n, "big")
        for tag, n in ((0xD0, 1), (0xD1, 2), (0xD2, 4), (0xD3, 8)):
            if -(1 << (8 * n - 1)) <= obj:
                return bytes([tag]) + obj.to_bytes(n, "big", signed=True)
    if isinstance(obj, float):
        return b"\xcb" + struct.pack(">d", obj)
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        return (bytes([0xA0 | len(b)]) if len(b) < 32 else b"\xd9" + bytes([len(b)]) if len(b) < 256
                else b"\xda" + struct.pack(">H", len(b))) + b
    if isinstance(obj, bytes):
        return b"\xc4" + bytes([len(obj)]) + obj
    if isinstance(obj, list):
        n = len(obj)
        head = bytes([0x90 | n]) if n < 16 else b"\xdc" + struct.pack(">H", n)
        return head + b"".join(mp(x) for x in obj)
    if isinstance(obj, dict):
        n = len(obj)
        head = bytes([0x80 | n]) if n < 16 else b"\xde" + struct.pack(">H", n)
        return head + b"".join(mp(k) + mp(v) for k, v in obj.items())
    raise TypeError(type(obj))


# ---------------------------------------------------------------------------
# Synthetic Hive dump
# ---------------------------------------------------------------------------

TALKER = "0x0211223344550000"
LISTENER = "0x02AABBCCDDEE0000"
SID2 = 0x0211223344551555      # redundant partner of STREAM_ID in the dump


def aem(nsr=5, fmt=2, bd=32, ch=2, spf=6, u=0):
    """64-bit AEM AAF stream format, assembled from the spec bit positions."""
    return (0x02 << 56) | (u << 55) | (nsr << 48) | (fmt << 40) | (bd << 32) | (ch << 22) | (spf << 12)


def out_desc(index, stream_id, dest="91:e0:f0:00:9f:4f", vlan=2, fmt=None, running=True, redundant=()):
    return {"_index (informative)": index,
            "dynamic": {"stream_format": f"0x{(aem() if fmt is None else fmt):016X}", "stream_running": running,
                        "counters": {"counter_type": 1, "counters": {"FRAMES_TX": 100}},
                        "stream_dynamic_info": {"stream_id": stream_id, "stream_dest_mac": dest if stream_id else None,
                                                "stream_vlan_id": vlan if stream_id else None}},
            "static": {"redundant_streams": list(redundant)}}


def in_desc(index, talker=None, talker_index=0, counters=None):
    t = ({"entity_id": talker, "stream_index": talker_index} if talker
         else {"entity_id": "0xFFFFFFFFFFFFFFFF", "stream_index": 65535})
    return {"_index (informative)": index,
            "dynamic": {"connected_talker": t, "connection_state": "CONNECTED" if talker else "NOT_CONNECTED",
                        "counters": {"counter_type": 1, "counters": counters or {}},
                        "stream_dynamic_info": {"stream_id": None}, "stream_format": f"0x{aem():016X}"},
            "static": {"redundant_streams": []}}


def entity(entity_id, name, outputs=(), inputs=(), dump_version=3, current=0):
    decoy = {"_index (informative)": 1, "stream_output_descriptors": [out_desc(0, f"0x{0x0999999999999999:016X}")],
             "stream_input_descriptors": []}
    return {"dump_version": dump_version, "entity_model_id": "0x0000000000000001",
            "adp_information": {"common": {"entity_id": entity_id}},
            "entity_model": {"entity_descriptor": {
                "dynamic": {"entity_name": name, "firmware_version": "1.0", "current_configuration": current},
                "configuration_descriptors": [
                    {"_index (informative)": 0, "stream_output_descriptors": list(outputs),
                     "stream_input_descriptors": list(inputs)}, decoy]}}}


def dump(*entities, version=1):
    return {"dump_version": version, "_dump_source (informative)": "synthetic", "entities": list(entities)}


def hx(v):
    return f"0x{v:016X}"


def talker_entity(**kw):
    outputs = kw.pop("outputs", None)
    if outputs is None:
        outputs = [out_desc(0, hx(STREAM_ID), redundant=[1]), out_desc(1, hx(SID2), redundant=[0])]
    return entity(TALKER, "Talker A", outputs=outputs, **kw)


@pytest.fixture
def measured(tmp_path):
    path, _ = build_stream(tmp_path, lost=-1)
    a = PcapAnalyzer(path)
    a.run()
    return a


def check(measured, *entities, version=1):
    snap = parse_ans(mp(dump(*entities, version=version)))
    return cross_check(measured.streams, snap)


def field_status(result, name, stream_pos=0):
    return {f["field"]: f["status"] for f in result["streams"][stream_pos]["fields"]}[name]


# ---------------------------------------------------------------------------
# MessagePack decoder
# ---------------------------------------------------------------------------

class TestMsgpackDecoder:
    def test_roundtrip_types(self):
        obj = {"a": [1, -1, -32, -33, 127, 128, 255, 256, 65535, 65536, 2**32, 2**64 - 1, -2**63],
               "b": None, "c": True, "d": False, "e": "日本語", "f": 1.5, "g": b"\x00\x01", "h": {"n": {"m": []}}}
        assert decode_msgpack(mp(obj)) == obj

    def test_uint64_max_is_not_turned_into_negative(self):
        assert decode_msgpack(b"\xcf" + b"\xff" * 8) == 2**64 - 1

    def test_nesting_limit_boundary(self):
        def nest(k):
            return b"\x91" * k + b"\x90"          # k+1 containers: k single-item arrays around an empty array
        decode_msgpack(nest(ans_parser.MAX_DEPTH - 1))          # exactly MAX_DEPTH containers
        with pytest.raises(AnsParseError, match="deep"):
            decode_msgpack(nest(ans_parser.MAX_DEPTH))          # one more

    @pytest.mark.parametrize("data", [
        b"\xdd\x7f\xff\xff\xff",                        # array declaring 2**31-1 items with no data
        b"\xdf\x7f\xff\xff\xff",                        # map declaring 2**31-1 pairs
        b"\xdc\xff\xff",                                # 65535 items, nothing behind them
        b"\x93\x01\x02",                                # truncated array
        b"\xa5abc",                                     # truncated string
        b"\xdb\x7f\xff\xff\xff",                        # string larger than the limit
        b"\xc6\x7f\xff\xff\xff",                        # binary larger than the limit
        b"",                                            # empty input
    ])
    def test_hostile_or_truncated_input(self, data):
        with pytest.raises(AnsParseError):
            decode_msgpack(data)

    def test_total_value_budget(self):
        inner = b"\xdd" + struct.pack(">I", 100_000) + b"\xc0" * 100_000     # 100k nils, within the per-container limit
        data = b"\x9f" + inner * 11 + b"\x90" * 4                              # 11 x 100k > 1M values in total
        with pytest.raises(AnsParseError, match="too many"):
            decode_msgpack(data)

    def test_container_item_limit(self):
        data = b"\xdd" + struct.pack(">I", ans_parser.MAX_CONTAINER_ITEMS + 1) + b"\xc0" * (ans_parser.MAX_CONTAINER_ITEMS + 1)
        with pytest.raises(AnsParseError, match="plausible"):
            decode_msgpack(data)

    def test_duplicate_map_key_rejected(self):
        with pytest.raises(AnsParseError, match="duplicate"):
            decode_msgpack(b"\x82\xa1a\x01\xa1a\x02")

    def test_non_string_map_key_rejected(self):
        with pytest.raises(AnsParseError, match="key"):
            decode_msgpack(b"\x81\x01\x02")

    def test_invalid_utf8_rejected(self):
        with pytest.raises(AnsParseError, match="UTF-8"):
            decode_msgpack(b"\xa1\xff")

    @pytest.mark.parametrize("data", [
        b"\xcb" + struct.pack(">d", math.nan),
        b"\xcb" + struct.pack(">d", math.inf),
        b"\xca" + struct.pack(">f", -math.inf),
    ])
    def test_non_finite_float_rejected(self, data):
        with pytest.raises(AnsParseError, match="non-finite"):
            decode_msgpack(data)

    @pytest.mark.parametrize("data", [
        b"\xd4\x01\x00", b"\xd5\x01\x00\x00", b"\xd6\x01" + b"\x00" * 4, b"\xd7\x01" + b"\x00" * 8,
        b"\xd8\x01" + b"\x00" * 16, b"\xc7\x01\x01\x00", b"\xc8\x00\x01\x01\x00", b"\xc9\x00\x00\x00\x01\x01\x00",
        b"\xd6\xff\x00\x00\x00\x00",                    # timestamp extension
        b"\xc1",                                        # reserved code
    ])
    def test_ext_types_and_reserved_code_rejected(self, data):
        with pytest.raises(AnsParseError, match="unsupported"):
            decode_msgpack(data)

    def test_trailing_data_rejected(self):
        with pytest.raises(AnsParseError, match="trailing"):
            decode_msgpack(b"\x01\x02")

    def test_load_ans_missing_file(self, tmp_path):
        with pytest.raises(AnsParseError, match="cannot read"):
            ans_parser.load_ans(str(tmp_path / "nope.ans"))

    def test_load_ans_size_limit(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ans_parser, "MAX_INPUT_BYTES", 16)
        p = tmp_path / "big.ans"
        p.write_bytes(b"\xc0" * 17)
        with pytest.raises(AnsParseError, match="larger"):
            ans_parser.load_ans(str(p))


# ---------------------------------------------------------------------------
# Snapshot parsing
# ---------------------------------------------------------------------------

class TestSnapshotParser:
    def test_basic_structure(self):
        snap = parse_ans(mp(dump(talker_entity(),
                                 entity(LISTENER, "Listener B", inputs=[in_desc(0, TALKER, 0)]))))
        assert snap.supported_version and snap.dump_version == 1
        t, l = snap.entities
        assert (t.name, len(t.outputs), l.name, len(l.inputs)) == ("Talker A", 2, "Listener B", 1)
        o = t.outputs[0]
        assert (o.stream_id, o.dest_mac, o.vlan_id, o.stream_format, o.redundant_streams) == (
            STREAM_ID, "91:e0:f0:00:9f:4f", 2, aem(), [1])
        assert l.inputs[0].connected_talker_entity == TALKER

    def test_active_configuration_only(self):
        """The decoy configuration 1 holds a different stream; it must be ignored while configuration 0 is active."""
        snap = parse_ans(mp(dump(talker_entity())))
        assert 0x0999999999999999 not in [o.stream_id for o in snap.entities[0].outputs]
        snap = parse_ans(mp(dump(talker_entity(current=1))))
        assert [o.stream_id for o in snap.entities[0].outputs] == [0x0999999999999999]

    def test_unknown_active_configuration_is_unsupported_not_guessed(self):
        snap = parse_ans(mp(dump(talker_entity(current=7))))
        assert not snap.entities[0].supported and snap.entities[0].outputs == []

    def test_unsupported_versions(self):
        assert not parse_ans(mp(dump(talker_entity(), version=2))).supported_version
        ent = parse_ans(mp(dump(talker_entity(dump_version=2)))).entities[0]
        assert not ent.supported and "dump_version" in ent.note

    def test_not_connected_marker_is_not_a_connection(self):
        snap = parse_ans(mp(dump(entity(LISTENER, "L", inputs=[in_desc(0, None)]))))
        assert snap.entities[0].inputs[0].connected_talker_entity is None

    def test_null_stream_id_stays_none(self):
        snap = parse_ans(mp(dump(entity(TALKER, "T", outputs=[out_desc(0, None)]))))
        assert snap.entities[0].outputs[0].stream_id is None

    @pytest.mark.parametrize("root", [[], {"dump_version": 1}, {"dump_version": 1, "entities": {}}])
    def test_bad_top_level(self, root):
        with pytest.raises(AnsParseError):
            parse_ans(mp(root))


# ---------------------------------------------------------------------------
# AEM AAF stream format (golden values worked out from the bit layout)
# ---------------------------------------------------------------------------

class TestAemFormat:
    def test_golden_96k_8ch_12spf(self):
        f, _ = decode_aem_aaf_format(0x020702200200C000)
        assert (f["sample_rate"], f["encoding"], f["bit_depth"], f["channels"], f["samples_per_frame"], f["up_to"]) == (
            96000, "INT32", 32, 8, 12, False)

    def test_golden_48k_2ch_6spf(self):
        f, _ = decode_aem_aaf_format(0x0205022000806000)
        assert (f["sample_rate"], f["channels"], f["samples_per_frame"]) == (48000, 2, 6)

    def test_golden_192k_8ch_24spf(self):
        f, _ = decode_aem_aaf_format(0x0209022002018000)
        assert (f["sample_rate"], f["channels"], f["samples_per_frame"]) == (192000, 8, 24)

    def test_channel_boundaries(self):
        base = aem(ch=0)
        assert decode_aem_aaf_format(base | (255 << 22))[0]["channels"] == 255
        assert decode_aem_aaf_format(base | (256 << 22))[0]["channels"] == 256
        assert decode_aem_aaf_format(base | (1023 << 22))[0]["channels"] == 1023

    def test_u_bit_means_upper_bound(self):
        assert decode_aem_aaf_format(aem(u=1))[0]["up_to"] is True

    @pytest.mark.parametrize("value", [
        aem() | (1 << 52),                       # reserved bits [54:52]
        aem() | 1,                               # reserved bits [11:0]
        (aem() & ~(0xFF << 56)) | (0x04 << 56),  # otherwise valid AAF fields, but subtype is CRF
        aem(nsr=0xF),                            # unknown nominal sample rate
        aem(fmt=0x01),                           # FLOAT32: not decoded by this tool
    ])
    def test_not_comparable_formats(self, value):
        fmt, reason = decode_aem_aaf_format(value)
        assert fmt is None and reason


# ---------------------------------------------------------------------------
# Cross-check
# ---------------------------------------------------------------------------

class TestCrossCheck:
    def test_all_fields_match(self, measured):
        r = check(measured, talker_entity())
        s = r["streams"][0]
        assert s["summary"] == {MATCH: 7, MISMATCH: 0, NOT_COMPARABLE: 0}
        assert s["reported_by"]["entity_name"] == "Talker A"

    @pytest.mark.parametrize("kwargs,fieldname", [
        ({"vlan": 3}, "vlan_id"),
        ({"dest": "91:e0:f0:00:00:01"}, "dest_mac"),
        ({"fmt": aem(ch=4)}, "channels"),
        ({"fmt": aem(nsr=7)}, "sample_rate"),
        ({"fmt": aem(bd=24)}, "bit_depth"),
        ({"fmt": aem(spf=12)}, "samples_per_frame"),
    ])
    def test_each_field_mismatch_is_isolated(self, measured, kwargs, fieldname):
        r = check(measured, talker_entity(outputs=[out_desc(0, hx(STREAM_ID), **kwargs)]))
        statuses = {f["field"]: f["status"] for f in r["streams"][0]["fields"]}
        assert statuses[fieldname] == MISMATCH
        assert [k for k, v in statuses.items() if v == MISMATCH] == [fieldname]

    def test_encoding_mismatch(self, measured):
        """INT24 container: bit depth 24 fits, so only the encoding and the bit depth differ from the measured INT32/32."""
        r = check(measured, talker_entity(outputs=[out_desc(0, hx(STREAM_ID), fmt=aem(fmt=3, bd=24))]))
        statuses = {f["field"]: f["status"] for f in r["streams"][0]["fields"]}
        assert [k for k, v in statuses.items() if v == MISMATCH] == ["encoding", "bit_depth"]

    def test_upper_bound_channels(self, measured):
        ok = check(measured, talker_entity(outputs=[out_desc(0, hx(STREAM_ID), fmt=aem(ch=8, u=1))]))
        assert field_status(ok, "channels") == MATCH
        bad = check(measured, talker_entity(outputs=[out_desc(0, hx(STREAM_ID), fmt=aem(ch=1, u=1))]))
        assert field_status(bad, "channels") == MISMATCH

    def test_non_aaf_reported_format_is_not_comparable_not_mismatch(self, measured):
        r = check(measured, talker_entity(outputs=[out_desc(0, hx(STREAM_ID), fmt=(0x04 << 56))]))
        assert {field_status(r, n) for n in ("sample_rate", "encoding", "bit_depth", "channels", "samples_per_frame")} == {NOT_COMPARABLE}
        assert field_status(r, "dest_mac") == MATCH

    def test_missing_dest_and_vlan_are_not_comparable(self, measured):
        o = out_desc(0, hx(STREAM_ID))
        o["dynamic"]["stream_dynamic_info"].update(stream_dest_mac=None, stream_vlan_id=None)
        r = check(measured, talker_entity(outputs=[o]))
        assert (field_status(r, "dest_mac"), field_status(r, "vlan_id")) == (NOT_COMPARABLE, NOT_COMPARABLE)

    def test_stream_missing_from_dump_is_not_a_mismatch(self, measured):
        r = check(measured, entity(TALKER, "T", outputs=[out_desc(0, hx(0x0777777777777777))]))
        s = r["streams"][0]
        assert s["status"] == "not_comparable" and s["fields"] == [] and s["summary"][MISMATCH] == 0

    def test_dump_only_streams_are_listed_but_never_mismatch(self, measured):
        r = check(measured, talker_entity())
        assert [u["stream_id"] for u in r["unpaired_reported"]] == [hx(SID2)]
        u = r["unpaired_reported"][0]
        assert u["redundant_partner_observed"] is True and "not a mismatch" in u["note"]

    def test_unrelated_device_on_other_link_is_not_a_mismatch(self, measured):
        other = entity("0x0200000000000001", "Elsewhere", outputs=[out_desc(0, hx(0x0200000000000001))])
        r = check(measured, talker_entity(), other)
        assert r["streams"][0]["summary"][MISMATCH] == 0
        assert hx(0x0200000000000001) in [u["stream_id"] for u in r["unpaired_reported"]]

    def test_null_stream_id_carries_no_identity(self, measured):
        r = check(measured, talker_entity(outputs=[out_desc(0, hx(STREAM_ID)), out_desc(1, None), out_desc(2, None)]))
        assert r["outputs_without_identity"] == 2
        assert r["streams"][0]["summary"][MATCH] == 7

    def test_duplicate_reported_stream_id_is_ambiguous(self, measured):
        second = entity("0x0200000000000009", "Other", outputs=[out_desc(0, hx(STREAM_ID))])
        r = check(measured, talker_entity(), second)
        s = r["streams"][0]
        assert s["status"] == "not_comparable" and "more than once" in s["reason"] and s["fields"] == []

    def test_same_stream_index_on_different_entities_does_not_confuse_pairing(self, measured):
        decoy = entity("0x0200000000000009", "Decoy", outputs=[out_desc(0, hx(0x0200000000000002), vlan=9)])
        r = check(measured, decoy, talker_entity())
        assert r["streams"][0]["reported_by"]["entity_name"] == "Talker A"
        assert r["streams"][0]["summary"][MISMATCH] == 0

    def test_unsupported_dump_version_fails_closed(self, measured):
        r = check(measured, talker_entity(), version=2)
        assert r["status"] == "not_comparable" and "unsupported dump_version" in r["reason"]
        assert r["streams"][0]["fields"] == [] and r["streams"][0]["status"] == "not_comparable"

    def test_unsupported_entity_is_skipped_and_named(self, measured):
        r = check(measured, talker_entity(dump_version=9))
        assert r["unsupported_entities"][0]["name"] == "Talker A"
        assert r["streams"][0]["status"] == "not_comparable"

    def test_connections_and_counters(self, measured):
        listener = entity(LISTENER, "Listener B", inputs=[
            in_desc(0, TALKER, 0, counters={"SEQ_NUM_MISMATCH": 5, "LATE_TIMESTAMP": 0, "MEDIA_RESET": 9, "FRAMES_RX": 1000}),
            in_desc(1, None)])
        r = check(measured, talker_entity(), listener)
        assert len(r["connections"]) == 1
        c = r["connections"][0]
        assert (c["stream_id"], c["observed_in_capture"]) == (hx(STREAM_ID), True)
        # only non-zero error counters are listed: zero counters, informational counters and absent ones are not
        assert [(x["counter"], x["value"]) for x in r["device_reported_nonzero_counters"]] == [("SEQ_NUM_MISMATCH", 5)]
        assert "unknown" in r["device_reported_nonzero_counters"][0]["note"]

    def test_clean_counters_produce_nothing(self, measured):
        listener = entity(LISTENER, "L", inputs=[in_desc(0, TALKER, 0, counters={"SEQ_NUM_MISMATCH": 0})])
        assert check(measured, talker_entity(), listener)["device_reported_nonzero_counters"] == []

    def test_values_seen_after_the_first_packet_are_checked(self, tmp_path):
        """The first packets match the dump, later ones go to another destination: must not false-pass."""
        frames = []
        for i in range(20):
            f = make_frame(make_aaf_header(i, i * 125_000, bytes(SAMPLES_PER_PKT * 8)))
            if i >= 10:
                f = bytes.fromhex("91e0f0000001") + f[6:]
            frames.append((100.0 + i * 0.000125, f))
        path = str(tmp_path / "chg.pcap")
        write_pcap(path, frames)
        a = PcapAnalyzer(path)
        a.run()
        assert a.streams[STREAM_ID].stats["avb_observed"]["dst_macs"] == ["91:e0:f0:00:9f:4f", "91:e0:f0:00:00:01"]
        r = check(a, talker_entity())
        assert field_status(r, "dest_mac") == MISMATCH

    def test_measured_values_are_not_modified_by_the_dump(self, measured):
        before = vars(measured.streams[STREAM_ID].metadata).copy()
        check(measured, talker_entity(outputs=[out_desc(0, hx(STREAM_ID), vlan=9, fmt=aem(ch=4))]))
        assert vars(measured.streams[STREAM_ID].metadata) == before

    def test_bit_depth_change_mid_stream_is_not_decoded_into_the_same_wav(self, tmp_path):
        frames = [(100.0 + i * 0.000125,
                   make_frame(make_aaf_header(i, i * 125_000, bytes(SAMPLES_PER_PKT * 8), bit_depth=32 if i < 5 else 24)))
                  for i in range(10)]
        path = str(tmp_path / "bd.pcap")
        write_pcap(path, frames)
        a = PcapAnalyzer(path)
        a.run()
        assert len(a.streams[STREAM_ID].packets) == 5


# ---------------------------------------------------------------------------
# Context + report + CLI
# ---------------------------------------------------------------------------

def write_dump(path, *entities, version=1):
    path.write_bytes(mp(dump(*entities, version=version)))
    return str(path)


class TestContextAndReport:
    def test_parse_failure_is_recorded_not_hidden(self, measured, tmp_path):
        bad = tmp_path / "bad.ans"
        bad.write_bytes(b"\xc1")
        ctx = build_ans_context(str(bad), measured.streams)
        assert not ctx.parsed and ctx.error and ctx.cross_check is None
        sec = report_sections(ctx)
        assert sec["device_reported_snapshot"]["requested"] is True
        assert sec["device_reported_snapshot"]["parsed"] is False
        assert sec["device_reported_snapshot"]["error"]
        assert sec["cross_check"] is None

    def test_report_has_caveat_and_separate_sections(self, measured, tmp_path):
        ctx = build_ans_context(write_dump(tmp_path / "ok.ans", talker_entity()), measured.streams)
        name = ReportGenerator.generate(measured, output_dir=str(tmp_path), ans=ctx)
        data = json.loads((tmp_path / name).read_text(encoding="utf-8"))
        assert data["device_reported_snapshot"]["caveat"] == CAVEAT
        assert "not a measurement" in CAVEAT and "unknown time" in CAVEAT
        assert data["device_reported_snapshot"]["file"] == "ok.ans"          # basename only, no path
        assert data["cross_check"]["streams"][0]["summary"]["MATCH"] == 7
        # the measured part is untouched by the dump and carries the new audit fields
        fmt = data["streams"][hex_key(STREAM_ID)]["format"]
        assert (fmt["bit_depth"], fmt["samples_per_frame"]) == (32, 6)
        assert fmt["observed"]["dst_macs"] == ["91:e0:f0:00:9f:4f"]

    def test_report_without_ans_has_no_new_sections(self, measured, tmp_path):
        name = ReportGenerator.generate(measured, output_dir=str(tmp_path))
        data = json.loads((tmp_path / name).read_text(encoding="utf-8"))
        assert "device_reported_snapshot" not in data and "cross_check" not in data

    def test_serial_numbers_never_reach_the_report(self, measured, tmp_path):
        e = talker_entity()
        e["entity_model"]["entity_descriptor"]["dynamic"]["serial_number"] = "SN-SECRET-123"
        ctx = build_ans_context(write_dump(tmp_path / "s.ans", e), measured.streams)
        name = ReportGenerator.generate(measured, output_dir=str(tmp_path), ans=ctx)
        assert "SN-SECRET-123" not in (tmp_path / name).read_text(encoding="utf-8")

    def test_ans_only_report_without_any_stream(self, tmp_path):
        empty = tmp_path / "empty.pcap"
        write_pcap(str(empty), [])
        a = PcapAnalyzer(str(empty))
        a.run()
        ctx = build_ans_context(write_dump(tmp_path / "o.ans", talker_entity()), a.streams)
        name = ReportGenerator.generate(a, output_dir=str(tmp_path), ans=ctx)
        data = json.loads((tmp_path / name).read_text(encoding="utf-8"))
        assert data["streams"] == {}
        assert data["cross_check"]["unpaired_reported"]            # reported streams listed, nothing flagged
        assert all(s["summary"]["MISMATCH"] == 0 for s in data["cross_check"]["streams"])


def hex_key(sid):
    return f"0x{sid:08X}"


class TestCli:
    def _run(self, tmp_path, *args):
        env = dict(os.environ, PYTHONIOENCODING="utf-8", NO_COLOR="1")
        return subprocess.run([sys.executable, os.path.join(ROOT, "aoip_scope.py"), "analyze", *args],
                              cwd=str(tmp_path), capture_output=True, text=True, env=env, timeout=60,
                              encoding="utf-8", errors="replace")

    def test_ans_option_shows_caveat_and_crosscheck(self, tmp_path):
        pcap, _ = build_stream(tmp_path, lost=-1)
        ans = write_dump(tmp_path / "d.ans", talker_entity())
        r = self._run(tmp_path, pcap, "--ans", ans, "--list")
        assert r.returncode == 0
        assert "Device-reported snapshot" in r.stdout
        assert "Cross-check" in r.stdout

    def test_unreadable_ans_does_not_stop_the_analysis(self, tmp_path):
        pcap, _ = build_stream(tmp_path, lost=-1)
        r = self._run(tmp_path, pcap, "--ans", str(tmp_path / "missing.ans"), "--list")
        assert r.returncode == 0
        assert "Could not use the .ans file" in r.stdout
        assert "AVB (AAF)" in r.stdout                               # the measured analysis still ran


# ---------------------------------------------------------------------------
# Hardening found by the independent audit
# ---------------------------------------------------------------------------

def frames_from(specs, tmp_path, name="x.pcap", nsr=5):
    """specs: (seq, channels, samples, dst_mac_or_None) -> analyzed PcapAnalyzer."""
    frames = []
    for n, (seq, ch, samples, dst) in enumerate(specs):
        f = make_frame(make_aaf_header(seq, n * 125_000, bytes(samples * ch * 4), channels=ch, nsr=nsr))
        if dst:
            f = bytes.fromhex(dst.replace(":", "")) + f[6:]
        frames.append((100.0 + n * 0.000125, f))
    path = str(tmp_path / name)
    write_pcap(path, frames)
    a = PcapAnalyzer(path)
    a.run()
    return a


def run_cli(tmp_path, *args):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", NO_COLOR="1")
    return subprocess.run([sys.executable, os.path.join(ROOT, "aoip_scope.py"), "analyze", *args],
                          cwd=str(tmp_path), capture_output=True, text=True, env=env, timeout=60,
                          encoding="utf-8", errors="replace")


class TestAuditHardening:
    @pytest.mark.parametrize("path,value", [
        (("entity_model", "entity_descriptor", "dynamic"), "invalid"),
        (("entity_model", "entity_descriptor", "dynamic"), [1, 2]),
        (("entity_model", "entity_descriptor"), "invalid"),
        (("entity_model",), []),
        (("adp_information",), "invalid"),
        (("entity_model", "entity_descriptor", "configuration_descriptors"), "invalid"),
        (("entity_model", "entity_descriptor", "configuration_descriptors"), [1, "x", None]),
    ])
    def test_wrong_typed_structure_never_escapes_as_another_exception(self, path, value):
        e = talker_entity()
        node = e
        for k in path[:-1]:
            node = node[k]
        node[path[-1]] = value
        try:
            parse_ans(mp(dump(e)))
        except AnsParseError:
            pass  # a clear parse error is acceptable; any other exception type fails the test

    @pytest.mark.parametrize("target,value", [
        ("dynamic", "bad"),
        ("stream_dynamic_info", [1]),
        ("counters", "bad"),
        ("connected_talker", "bad"),
    ])
    def test_wrong_typed_descriptor_fields(self, target, value):
        e = entity(LISTENER, "L", outputs=[out_desc(0, hx(STREAM_ID))], inputs=[in_desc(0, TALKER, 0)])
        cfg = e["entity_model"]["entity_descriptor"]["configuration_descriptors"][0]
        for d in cfg["stream_output_descriptors"] + cfg["stream_input_descriptors"]:
            if target == "dynamic":
                d["dynamic"] = value
            elif target == "stream_dynamic_info":
                d["dynamic"]["stream_dynamic_info"] = value
            else:
                d["dynamic"][target] = value
        snap = parse_ans(mp(dump(e)))
        assert len(snap.entities) == 1

    @pytest.mark.parametrize("text", ["0x" + "F" * 17, "0x", "0xZZ", "3CC0", "-0x1", " 0x1", "0x1 "])
    def test_malformed_hex_ids_are_ignored(self, text):
        snap = parse_ans(mp(dump(entity(TALKER, "T", outputs=[out_desc(0, text)]))))
        assert snap.entities[0].outputs[0].stream_id is None

    def test_input_counters_in_direct_layout_are_read(self, measured):
        """Real dumps hold listener counters directly under 'counters' (outputs use a wrapper)."""
        inp = in_desc(0, TALKER, 0)
        inp["dynamic"]["counters"] = {"SEQ_NUM_MISMATCH": 3, "FRAMES_RX": 10}
        r = check(measured, talker_entity(), entity(LISTENER, "L", inputs=[inp]))
        assert [(c["counter"], c["value"]) for c in r["device_reported_nonzero_counters"]] == [("SEQ_NUM_MISMATCH", 3)]

    def test_output_counters_in_wrapper_layout_are_still_read(self):
        snap = parse_ans(mp(dump(talker_entity())))
        assert snap.entities[0].outputs[0].counters["FRAMES_TX"] == 100

    @pytest.mark.parametrize("value", [
        aem() + (1 << 64),                    # does not fit in 64 bits
        -1,
        aem(ch=0), aem(bd=0), aem(spf=0),     # structurally empty formats
    ])
    def test_invalid_aem_values_are_not_comparable(self, value):
        fmt, reason = decode_aem_aaf_format(value)
        assert fmt is None and reason

    def test_format_change_mid_stream_blocks_a_false_match(self, tmp_path):
        """First half equals the dump (2ch); the second half is 4ch. Both halves must show in the result."""
        a = frames_from([(i, 2, 6, None) for i in range(10)] + [(i, 4, 6, None) for i in range(10, 20)], tmp_path)
        obs = a.streams[STREAM_ID].stats["avb_observed"]
        assert obs["rejected_packets"] == 10 and obs["rejected_formats"][0]["channels"] == 4
        r = check(a, talker_entity())
        assert field_status(r, "channels") == NOT_COMPARABLE
        assert field_status(r, "sample_rate") == NOT_COMPARABLE
        note = [f for f in r["streams"][0]["fields"] if f["field"] == "channels"][0]["note"]
        assert "different or malformed" in note
        assert field_status(r, "dest_mac") == MATCH       # network fields are unaffected

    def test_late_duplicate_with_other_destination_is_still_observed(self, tmp_path):
        specs = ([(i, 2, 6, None) for i in range(10)] + [(5, 2, 6, "91:e0:f0:00:00:09")]
                 + [(i, 2, 6, None) for i in range(10, 14)])
        a = frames_from(specs, tmp_path)
        assert "91:e0:f0:00:00:09" in a.streams[STREAM_ID].stats["avb_observed"]["dst_macs"]
        assert field_status(check(a, talker_entity()), "dest_mac") == MISMATCH

    def test_one_sample_variation_is_accepted_only_where_the_rate_is_not_a_multiple_of_8000(self, tmp_path):
        """44.1 kHz: 5/6 alternation is legal packetization. 48 kHz: 6 -> 7 samples is a real change."""
        a44 = frames_from([(i, 2, 5 + (i % 2), None) for i in range(20)], tmp_path, "a.pcap", nsr=4)
        assert len(a44.streams[STREAM_ID].packets) == 20
        assert a44.streams[STREAM_ID].stats["avb_observed"]["rejected_packets"] == 0
        assert a44.streams[STREAM_ID].stats["avb_observed"]["samples_per_frame"] == [5, 6]
        a48 = frames_from([(i, 2, 6 + (i % 2), None) for i in range(20)], tmp_path, "b.pcap", nsr=5)
        assert len(a48.streams[STREAM_ID].packets) == 10                 # the 7-sample packets are rejected
        assert a48.streams[STREAM_ID].stats["avb_observed"]["rejected_packets"] == 10

    def test_variable_packet_size_with_sparse_timestamps_has_no_jitter(self, tmp_path):
        """Media time must be predicted from the samples actually carried, not from 'packets x current size'."""
        frames, cum = [], 0
        for i in range(200):
            spf = 5 + (i % 2)
            pdu = make_aaf_header(i, round(cum * 1e9 / 44100), bytes(spf * 8), nsr=4, tv=(i % 4 == 0))
            frames.append((100.0 + cum / 44100, make_frame(pdu)))
            cum += spf
        path = str(tmp_path / "v.pcap")
        write_pcap(path, frames)
        a = PcapAnalyzer(path)
        a.run()
        s = a.streams[STREAM_ID]
        assert len(s.packets) == 200 and s.stats["avb_observed"]["rejected_packets"] == 0
        assert s.stats["max_jitter"] < 1e-6

    def test_large_packet_size_change_is_rejected(self, tmp_path):
        a = frames_from([(i, 2, 6, None) for i in range(10)] + [(i, 2, 12, None) for i in range(10, 20)], tmp_path)
        assert len(a.streams[STREAM_ID].packets) == 10
        assert a.streams[STREAM_ID].stats["avb_observed"]["rejected_packets"] == 10

    def test_malformed_packet_of_known_stream_leaves_a_trace(self, tmp_path):
        good = [make_frame(make_aaf_header(i, i * 125_000, bytes(SAMPLES_PER_PKT * 8))) for i in range(5)]
        bad = make_frame(make_aaf_header(5, 5 * 125_000, bytes(7)))        # not a whole number of frames
        path = str(tmp_path / "m.pcap")
        write_pcap(path, [(100.0 + n * 0.000125, f) for n, f in enumerate(good + [bad])])
        a = PcapAnalyzer(path)
        a.run()
        assert a.streams[STREAM_ID].stats["avb_observed"]["rejected_packets"] == 1

    def test_duplicate_entity_stream_index_is_ambiguous_not_overwritten(self, measured):
        twin = entity(TALKER, "Twin of Talker A", outputs=[out_desc(0, hx(0x0211223344559999))])  # same entity id and index
        listener = entity(LISTENER, "L", inputs=[in_desc(0, TALKER, 0)])
        r = check(measured, talker_entity(), twin, listener)
        c = r["connections"][0]
        assert c["stream_id"] is None and "ambiguous" in c["note"]

    def test_caveat_is_in_both_json_sections(self, measured, tmp_path):
        ctx = build_ans_context(write_dump(tmp_path / "c.ans", talker_entity()), measured.streams)
        sec = report_sections(ctx)
        assert sec["device_reported_snapshot"]["caveat"] == CAVEAT
        assert sec["cross_check"]["caveat"] == CAVEAT

    def test_reported_names_appear_only_after_the_caveat(self, tmp_path):
        pcap, _ = build_stream(tmp_path, lost=-1)
        out = run_cli(tmp_path, pcap, "--ans", write_dump(tmp_path / "n.ans", talker_entity()), "--list").stdout
        assert "Talker A" in out
        assert out.index("Device-reported snapshot") < out.index("Talker A")

    def test_device_names_with_markup_characters_are_printed_literally(self, tmp_path):
        pcap, _ = build_stream(tmp_path, lost=-1)
        e = talker_entity()
        e["entity_model"]["entity_descriptor"]["dynamic"]["entity_name"] = "[b]X[/b][x"
        r = run_cli(tmp_path, pcap, "--ans", write_dump(tmp_path / "e.ans", e), "--list")
        assert r.returncode == 0 and "[b]X[/b][x" in r.stdout


class TestDefenceInDepth:
    def test_wrong_typed_dynamic_still_yields_a_usable_entity(self):
        """Tolerant parsing: a bad 'dynamic' loses the name, but the entity and its streams are still read."""
        e = talker_entity()
        e["entity_model"]["entity_descriptor"]["dynamic"] = "invalid"
        snap = parse_ans(mp(dump(e)))
        ent = snap.entities[0]
        assert ent.name is None and ent.supported is False and ent.note == "active configuration not found"

    def test_unexpected_error_inside_one_entity_is_contained(self, monkeypatch):
        """Safety net: whatever goes wrong while reading one entity must not take down the dump or the CLI."""
        real = ans_parser._parse_entity

        def boom(e):
            if _entity_id_of(e) == TALKER:
                raise AttributeError("simulated schema surprise")
            return real(e)

        monkeypatch.setattr(ans_parser, "_parse_entity", boom)
        snap = parse_ans(mp(dump(talker_entity(), entity(LISTENER, "L", inputs=[in_desc(0, None)]))))
        bad, good = snap.entities
        assert bad.supported is False and bad.note == "malformed entity structure"
        assert good.supported is True and good.name == "L"

    def test_console_shows_the_actual_caveat_text(self, tmp_path):
        pcap, _ = build_stream(tmp_path, lost=-1)
        out = run_cli(tmp_path, pcap, "--ans", write_dump(tmp_path / "k.ans", talker_entity()), "--list").stdout
        flat = " ".join(re.sub(r"[^ -~]+", " ", out).replace("|", " ").split())  # drop box-drawing / mojibake
        assert "not a measurement of this capture" in flat
        assert "snapshot taken at an unknown time" in flat


def _entity_id_of(e):
    return e["adp_information"]["common"]["entity_id"]


class TestAuditRound2:
    def test_first_unsupported_packet_does_not_disable_the_stream(self, tmp_path):
        bad = make_frame(make_aaf_header(0, 0, bytes(SAMPLES_PER_PKT * 8), fmt=0x01))          # FLOAT32: unsupported
        good = [make_frame(make_aaf_header(i, i * 125_000, bytes(SAMPLES_PER_PKT * 8))) for i in range(1, 6)]
        path = str(tmp_path / "u.pcap")
        write_pcap(path, [(100.0 + n * 0.000125, f) for n, f in enumerate([bad] + good)])
        a = PcapAnalyzer(path)
        a.run()
        assert len(a.streams[STREAM_ID].packets) == 5
        assert STREAM_ID not in a.avtp_skipped

    def test_unsupported_packet_of_a_known_stream_still_reveals_its_destination(self, tmp_path):
        good = [make_frame(make_aaf_header(i, i * 125_000, bytes(SAMPLES_PER_PKT * 8))) for i in range(5)]
        bad = make_frame(make_aaf_header(5, 5 * 125_000, bytes(SAMPLES_PER_PKT * 8), fmt=0x01))
        bad = bytes.fromhex("91e0f0000009") + bad[6:]
        path = str(tmp_path / "k.pcap")
        write_pcap(path, [(100.0 + n * 0.000125, f) for n, f in enumerate(good + [bad])])
        a = PcapAnalyzer(path)
        a.run()
        assert "91:e0:f0:00:00:09" in a.streams[STREAM_ID].stats["avb_observed"]["dst_macs"]
        assert field_status(check(a, talker_entity()), "dest_mac") == MISMATCH

    def test_observation_lists_are_bounded(self, tmp_path):
        frames = []
        for i in range(60):
            f = make_frame(make_aaf_header(i, i * 125_000, bytes(SAMPLES_PER_PKT * 8)))
            frames.append((100.0 + i * 0.000125, bytes.fromhex("91e0f000%04x" % i) + f[6:]))
        path = str(tmp_path / "many.pcap")
        write_pcap(path, frames)
        a = PcapAnalyzer(path)
        a.run()
        obs = a.streams[STREAM_ID].stats["avb_observed"]
        assert len(obs["dst_macs"]) == 16 and obs["truncated"] is True
        assert field_status(check(a, talker_entity()), "dest_mac") == MISMATCH

    def test_reported_bit_depth_larger_than_its_container_is_not_comparable(self):
        fmt, reason = decode_aem_aaf_format(aem(fmt=4, bd=24))      # INT16 with 24 bits
        assert fmt is None and "container" in reason


class TestSparseTimestampAfterLoss:
    def test_invalid_timestamp_packets_after_a_loss_still_get_the_right_media_time(self, tmp_path):
        """tv=1 on every 4th packet; packet 6 is lost, so packet 7 (tv=0) must be placed after the hole."""
        from test_avtp import build_custom
        a = build_custom(tmp_path, [i for i in range(60) if i != 6], tv_every=4)
        s = a.streams[STREAM_ID]
        assert sum(e["count"] for e in s.error_log) == 1
        assert s.stats["max_jitter"] < 1e-6


# ---------------------------------------------------------------------------
# 2026-12 監査の指摘への対応
# ---------------------------------------------------------------------------

class TestAuditRound3:
    def test_json_text_dump_gets_a_clear_message(self):
        with pytest.raises(AnsParseError, match="JSON"):
            parse_ans(b'  {"dump_version": 1, "entities": []}')
        with pytest.raises(AnsParseError, match="JSON"):
            parse_ans(b'\xef\xbb\xbf{"dump_version": 1}')       # UTF-8 BOM 付き

    def test_untagged_capture_makes_vlan_not_comparable(self, tmp_path):
        # ミラーポートが VLAN タグを外したキャプチャ: 機器の設定違いではないので MISMATCH にしない
        frames = [(100.0 + n * 0.000125,
                   make_frame(make_aaf_header(n, n * 125_000, bytes(6 * 2 * 4)), vlan=None)) for n in range(10)]
        path = str(tmp_path / "untagged.pcap")
        write_pcap(path, frames)
        a = PcapAnalyzer(path)
        a.run()
        r = cross_check(a.streams, parse_ans(mp(dump(talker_entity()))))
        assert field_status(r, "vlan_id") == NOT_COMPARABLE
        assert field_status(r, "dest_mac") == MATCH

    def test_manual_option_is_refused_for_avb(self, tmp_path):
        pcap, _ = build_stream(tmp_path, lost=-1)
        r = run_cli(tmp_path, pcap, "--ssrc", hex(STREAM_ID), "--manual", "--out", "x.wav")
        assert "--manual is for RTP streams only" in r.stdout
        assert not (tmp_path / "x.wav").exists()
