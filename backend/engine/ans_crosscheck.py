import os
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

try:
    from backend.engine.ans_parser import AnsParseError, AvdeccSnapshot, ReportedStream, load_ans
    from backend.engine.avtp_parser import AAF_FORMAT_ENCODING, AAF_NSR_HZ, AVTP_SUBTYPE_AAF
except ImportError:
    from engine.ans_parser import AnsParseError, AvdeccSnapshot, ReportedStream, load_ans
    from engine.avtp_parser import AAF_FORMAT_ENCODING, AAF_NSR_HZ, AVTP_SUBTYPE_AAF

MATCH = "MATCH"
MISMATCH = "MISMATCH"
NOT_COMPARABLE = "NOT_COMPARABLE"

CAVEAT = (
    "The .ans file is a Hive/AVDECC network-state dump. Its contents are shown here only as decoded from that file: "
    "a device-reported snapshot taken at an unknown time, not a measurement of this capture. "
    "Cross-check results compare individual fields only (MATCH = that field agrees) and are not a statement about stream health."
)

COUNTER_NOTE = "Cumulative value up to the time of the dump; when it occurred, on which link, and whether it relates to this capture is unknown."

# Listener-side stream input counters that indicate a problem when non-zero
ERROR_COUNTERS = (
    "SEQ_NUM_MISMATCH", "LATE_TIMESTAMP", "EARLY_TIMESTAMP", "TIMESTAMP_NOT_VALID",
    "TIMESTAMP_UNCERTAIN", "STREAM_INTERRUPTED", "MEDIA_UNLOCKED", "UNSUPPORTED_FORMAT",
)


def hex_id(v: Optional[int]) -> Optional[str]:
    return f"0x{v:016X}" if v is not None else None


def decode_aem_aaf_format(value: int) -> Tuple[Optional[dict], Optional[str]]:
    """Split a 64-bit AEM stream format of AAF (IEEE 1722.1 / 1722-2016) into its fields.
    Layout: subtype[63:56] U[55] reserved[54:52] nsr[51:48] format[47:40] bit_depth[39:32]
            channels_per_frame[31:22] samples_per_frame[21:12] reserved[11:0]
    Returns (fields, None) or (None, reason it cannot be compared)."""
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        return None, "stream format is not a 64-bit value"
    if (value >> 56) & 0xFF != AVTP_SUBTYPE_AAF:
        return None, "not an AAF stream format"
    if (value >> 52) & 0x7 or value & 0xFFF:
        return None, "reserved bits set in stream format"
    nsr = (value >> 48) & 0xF
    fmt = (value >> 40) & 0xFF
    sample_rate = AAF_NSR_HZ.get(nsr)
    encoding = AAF_FORMAT_ENCODING.get(fmt)
    if sample_rate is None or encoding is None:
        return None, f"unsupported nsr={nsr} / format={fmt}"
    container_bits = {"INT32": 32, "INT24": 24, "INT16": 16}[encoding]
    if (value >> 32) & 0xFF > container_bits:
        return None, "bit depth exceeds the container of the stream format"
    fields = {
        "up_to": bool((value >> 55) & 1),  # U=1: channels_per_frame is a maximum
        "sample_rate": sample_rate,
        "encoding": encoding,
        "bit_depth": (value >> 32) & 0xFF,
        "channels": (value >> 22) & 0x3FF,
        "samples_per_frame": (value >> 12) & 0x3FF,
    }
    if 0 in (fields["bit_depth"], fields["channels"], fields["samples_per_frame"]):
        return None, "stream format has a zero bit depth, channel count or samples per frame"
    return fields, None


def _field(name, measured, reported, status, note=None) -> dict:
    d = {"field": name, "measured": measured, "reported": reported, "status": status}
    if note:
        d["note"] = note
    return d


def _compare_observed(name, observed: list, reported) -> dict:
    """Every value seen on the wire must equal the reported one (first packet alone is not enough)."""
    if reported is None:
        return _field(name, observed, None, NOT_COMPARABLE, "not reported in the dump")
    return _field(name, observed, reported, MATCH if observed and all(o == reported for o in observed) else MISMATCH)


def _compare_scalar(name, measured, reported) -> dict:
    if reported is None:
        return _field(name, measured, None, NOT_COMPARABLE, "not reported in the dump")
    return _field(name, measured, reported, MATCH if measured == reported else MISMATCH)


def _compare_streams(sid: int, stream, rep: ReportedStream) -> List[dict]:
    m = stream.metadata
    obs = stream.stats.get("avb_observed") or {}
    vlan_ids = obs.get("vlan_ids", [m.vlan_id])
    if rep.vlan_id is not None and vlan_ids and all(v is None for v in vlan_ids):
        # タグなしで記録されたのはキャプチャ方法（ミラーポートがタグを外す等）のせいで、機器の不一致とは言えない
        vlan_field = _field("vlan_id", vlan_ids, rep.vlan_id, NOT_COMPARABLE,
                            "frames were captured without a VLAN tag (e.g. stripped by the mirror port)")
    else:
        vlan_field = _compare_observed("vlan_id", vlan_ids, rep.vlan_id)
    fields = [
        _compare_observed("dest_mac", obs.get("dst_macs", [m.dst_mac]), rep.dest_mac),
        vlan_field,
    ]
    if rep.stream_format is None:
        reason = "stream format not reported in the dump"
        for name, measured in (("sample_rate", m.sample_rate), ("encoding", m.encoding), ("bit_depth", m.bit_depth),
                               ("channels", m.channels), ("samples_per_frame", obs.get("samples_per_frame"))):
            fields.append(_field(name, measured, None, NOT_COMPARABLE, reason))
        return fields

    fmt, why = decode_aem_aaf_format(rep.stream_format)
    if fmt is None:
        for name, measured in (("sample_rate", m.sample_rate), ("encoding", m.encoding), ("bit_depth", m.bit_depth),
                               ("channels", m.channels), ("samples_per_frame", obs.get("samples_per_frame"))):
            fields.append(_field(name, measured, f"0x{rep.stream_format:016X}", NOT_COMPARABLE, why))
        return fields

    fields.append(_compare_scalar("sample_rate", m.sample_rate, fmt["sample_rate"]))
    fields.append(_compare_scalar("encoding", m.encoding, fmt["encoding"]))
    fields.append(_compare_scalar("bit_depth", m.bit_depth, fmt["bit_depth"]))
    if fmt["up_to"]:  # reported value is an upper bound
        ok = m.channels is not None and m.channels <= fmt["channels"]
        fields.append(_field("channels", m.channels, f"<= {fmt['channels']}", MATCH if ok else MISMATCH,
                             "reported as an upper bound (U=1)"))
    else:
        fields.append(_compare_scalar("channels", m.channels, fmt["channels"]))
    spf = obs.get("samples_per_frame") or [m.samples_per_frame]
    if len(spf) > 1:
        fields.append(_field("samples_per_frame", spf, fmt["samples_per_frame"], NOT_COMPARABLE,
                             "packet size varies in the capture"))
    else:
        fields.append(_compare_scalar("samples_per_frame", spf[0], fmt["samples_per_frame"]))
    rejected = obs.get("rejected_packets", 0)
    if rejected:
        # The capture itself disagrees about the format: no single reported format can honestly "match"
        for f in fields:
            if f["field"] in ("sample_rate", "encoding", "bit_depth", "channels", "samples_per_frame"):
                f["status"] = NOT_COMPARABLE
                f["note"] = f"{rejected} packet(s) with a different or malformed format were seen in this capture"
    return fields


def _summary(fields: List[dict]) -> Dict[str, int]:
    s = {MATCH: 0, MISMATCH: 0, NOT_COMPARABLE: 0}
    for f in fields:
        s[f["status"]] += 1
    return s


def _stream_ref(rep: ReportedStream) -> dict:
    return {"entity_id": rep.entity_id, "entity_name": rep.entity_name, "stream_index": rep.index,
            "direction": rep.direction}


def cross_check(streams: dict, snapshot: AvdeccSnapshot) -> dict:
    """Compare AVB streams measured in the capture against the dump. Measured values are never modified.
    MISMATCH is reserved for a field where both sides have a value and the values disagree; a stream or
    device that only one side knows about is never a MISMATCH."""
    avb = {sid: s for sid, s in streams.items() if s.metadata.protocol.startswith("AVB")}
    result = {"status": "compared", "reason": None, "streams": [], "unpaired_reported": [],
              "outputs_without_identity": 0, "unsupported_entities": [], "connections": [],
              "device_reported_nonzero_counters": []}

    if not snapshot.supported_version:
        result["status"] = NOT_COMPARABLE.lower()
        result["reason"] = f"unsupported dump_version {snapshot.dump_version}: no comparison was made"
        for sid in avb:
            result["streams"].append({"stream_id": hex_id(sid), "reported_by": None, "status": "not_comparable",
                                      "reason": result["reason"], "fields": [], "summary": _summary([])})
        return result

    # Index reported outputs by stream_id. Null ids carry no identity; duplicated ids are ambiguous.
    index: Dict[int, List[ReportedStream]] = {}
    all_outputs: Dict[Tuple[str, int], ReportedStream] = {}
    ambiguous_keys = set()  # (entity_id, index) reported more than once: never resolved by guessing
    for ent in snapshot.entities:
        if not ent.supported:
            result["unsupported_entities"].append({"entity_id": ent.entity_id, "name": ent.name, "reason": ent.note})
            continue
        for o in ent.outputs:
            key = (ent.entity_id.upper(), o.index)
            if key in all_outputs:
                ambiguous_keys.add(key)
            all_outputs[key] = o
            if o.stream_id is None:
                result["outputs_without_identity"] += 1
            else:
                index.setdefault(o.stream_id, []).append(o)

    for sid, stream in avb.items():
        reps = index.get(sid, [])
        entry = {"stream_id": hex_id(sid), "reported_by": None, "status": "not_comparable", "reason": None,
                 "fields": [], "summary": _summary([])}
        if not reps:
            entry["reason"] = "stream is not reported in the dump"
        elif len(reps) > 1:
            entry["reason"] = "the dump reports this stream_id more than once (ambiguous)"
        else:
            entry["status"] = "compared"
            entry["reported_by"] = _stream_ref(reps[0])
            entry["reported_running"] = reps[0].running
            entry["fields"] = _compare_streams(sid, stream, reps[0])
            entry["summary"] = _summary(entry["fields"])
        result["streams"].append(entry)

    # Reported streams that were not observed: expected for other links, other networks (redundancy) or other times
    for sid, reps in index.items():
        if sid in avb:
            continue
        for rep in reps:
            partner_seen = None
            if rep.redundant_streams:
                partner_seen = any(
                    (rep.entity_id.upper(), i) not in ambiguous_keys
                    and (p := all_outputs.get((rep.entity_id.upper(), i))) is not None and p.stream_id in avb
                    for i in rep.redundant_streams)
            result["unpaired_reported"].append({
                **_stream_ref(rep), "stream_id": hex_id(sid), "running": rep.running,
                "redundant_partner_observed": partner_seen,
                "note": "no matching audio stream was analyzed in this capture (other link or network, not streaming when captured, or a non-audio stream such as CRF); not a mismatch",
            })

    # Connections and listener-side counters, as reported
    for ent in snapshot.entities:
        if not ent.supported:
            continue
        for inp in ent.inputs:
            talker_sid = None
            if inp.connected_talker_entity is not None and inp.connected_talker_index is not None:
                tkey = (inp.connected_talker_entity.upper(), inp.connected_talker_index)
                t = None if tkey in ambiguous_keys else all_outputs.get(tkey)
                talker_sid = t.stream_id if t is not None else None
                result["connections"].append({
                    "listener_entity_id": ent.entity_id, "listener_entity_name": ent.name,
                    "listener_stream_index": inp.index, "connection_state": inp.connection_state,
                    "talker_entity_id": inp.connected_talker_entity, "talker_stream_index": inp.connected_talker_index,
                    "stream_id": hex_id(talker_sid), "observed_in_capture": talker_sid in avb if talker_sid else None,
                    **({"note": "talker stream is reported more than once in the dump (ambiguous)"} if tkey in ambiguous_keys else {}),
                })
            for name in ERROR_COUNTERS:
                v = inp.counters.get(name)
                if v:
                    result["device_reported_nonzero_counters"].append({
                        "entity_id": ent.entity_id, "entity_name": ent.name, "stream_index": inp.index,
                        "stream_id": hex_id(talker_sid), "counter": name, "value": v, "note": COUNTER_NOTE,
                    })
    return result


@dataclass
class AnsContext:
    file: str                       # basename only
    parsed: bool
    error: Optional[str]
    snapshot: Optional[AvdeccSnapshot]
    cross_check: Optional[dict]


def build_ans_context(path: str, streams: dict) -> AnsContext:
    name = os.path.basename(path)
    try:
        snap = load_ans(path)
    except AnsParseError as e:
        return AnsContext(file=name, parsed=False, error=str(e), snapshot=None, cross_check=None)
    return AnsContext(file=name, parsed=True, error=None, snapshot=snap, cross_check=cross_check(streams, snap))


def report_sections(ctx: AnsContext) -> dict:
    """JSON sections added to the diagnostic report when --ans was given."""
    snap = ctx.snapshot
    reported = {
        "caveat": CAVEAT, "requested": True, "file": ctx.file, "parsed": ctx.parsed, "error": ctx.error,
        "supported_version": snap.supported_version if snap else None,
        "dump_version": snap.dump_version if snap else None,
        "source": snap.source if snap else None,
        "entities": [
            {"entity_id": e.entity_id, "name": e.name, "firmware": e.firmware, "model_id": e.model_id,
             "dump_version": e.dump_version, "supported": e.supported, "note": e.note,
             "stream_outputs": len(e.outputs), "stream_inputs": len(e.inputs)}
            for e in (snap.entities if snap else [])
        ],
    }
    cc = ctx.cross_check
    if cc is not None:
        reported["connections"] = cc["connections"]
        reported["device_reported_nonzero_counters"] = cc["device_reported_nonzero_counters"]
    return {"device_reported_snapshot": reported,
            "cross_check": ({"caveat": CAVEAT,
                             **{k: v for k, v in cc.items() if k not in ("connections", "device_reported_nonzero_counters")}}
                            if cc is not None else None)}
