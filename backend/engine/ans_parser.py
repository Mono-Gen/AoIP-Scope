import math
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Hard limits for untrusted input (a dump file is data, never code)
MAX_INPUT_BYTES = 32 * 1024 * 1024
MAX_DEPTH = 64              # nested containers
MAX_CONTAINER_ITEMS = 100_000
MAX_TOTAL_VALUES = 1_000_000
MAX_STR_BYTES = 1 * 1024 * 1024
MAX_BIN_BYTES = 8 * 1024 * 1024

# Dump format versions this tool understands (Hive "AVE" dump: file level / per entity)
SUPPORTED_DUMP_VERSION = 1
SUPPORTED_ENTITY_DUMP_VERSION = 3


class AnsParseError(Exception):
    pass


class _Reader:
    """Minimal MessagePack decoder with strict limits. Rejects ext types, duplicate/non-string map keys,
    non-finite floats and trailing bytes."""

    def __init__(self, data: bytes):
        self.d = data
        self.p = 0
        self.count = 0

    def _take(self, n: int) -> bytes:
        if n < 0 or self.p + n > len(self.d):
            raise AnsParseError("truncated data")
        b = self.d[self.p:self.p + n]
        self.p += n
        return b

    def _remaining(self) -> int:
        return len(self.d) - self.p

    def _uint(self, n: int) -> int:
        return int.from_bytes(self._take(n), "big")

    def _str(self, n: int) -> str:
        if n > MAX_STR_BYTES:
            raise AnsParseError(f"string too long ({n} bytes)")
        raw = self._take(n)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise AnsParseError("invalid UTF-8 in string")

    def _bin(self, n: int) -> bytes:
        if n > MAX_BIN_BYTES:
            raise AnsParseError(f"binary too long ({n} bytes)")
        return self._take(n)

    def _array(self, n: int, open_containers: int) -> list:
        if open_containers >= MAX_DEPTH:
            raise AnsParseError("nesting too deep")
        if n > MAX_CONTAINER_ITEMS or n > self._remaining():
            raise AnsParseError(f"array length {n} is not plausible")
        return [self.value(open_containers + 1) for _ in range(n)]

    def _map(self, n: int, open_containers: int) -> dict:
        if open_containers >= MAX_DEPTH:
            raise AnsParseError("nesting too deep")
        if n > MAX_CONTAINER_ITEMS or n * 2 > self._remaining():
            raise AnsParseError(f"map length {n} is not plausible")
        out = {}
        for _ in range(n):
            key = self.value(open_containers + 1)
            if not isinstance(key, str):
                raise AnsParseError("map key is not a string")
            if key in out:
                raise AnsParseError(f"duplicate map key {key!r}")
            out[key] = self.value(open_containers + 1)
        return out

    def value(self, open_containers: int = 0) -> Any:
        self.count += 1
        if self.count > MAX_TOTAL_VALUES:
            raise AnsParseError("too many values")
        t = self._take(1)[0]
        if t <= 0x7F:
            return t
        if t >= 0xE0:
            return t - 0x100
        if 0xA0 <= t <= 0xBF:
            return self._str(t & 0x1F)
        if 0x90 <= t <= 0x9F:
            return self._array(t & 0x0F, open_containers)
        if 0x80 <= t <= 0x8F:
            return self._map(t & 0x0F, open_containers)
        if t == 0xC0:
            return None
        if t == 0xC2:
            return False
        if t == 0xC3:
            return True
        if t in (0xC4, 0xC5, 0xC6):
            return self._bin(self._uint({0xC4: 1, 0xC5: 2, 0xC6: 4}[t]))
        if t in (0xCA, 0xCB):
            f = struct.unpack(">f" if t == 0xCA else ">d", self._take(4 if t == 0xCA else 8))[0]
            if not math.isfinite(f):
                raise AnsParseError("non-finite float")
            return f
        if t in (0xCC, 0xCD, 0xCE, 0xCF):
            return self._uint({0xCC: 1, 0xCD: 2, 0xCE: 4, 0xCF: 8}[t])
        if t in (0xD0, 0xD1, 0xD2, 0xD3):
            return int.from_bytes(self._take({0xD0: 1, 0xD1: 2, 0xD2: 4, 0xD3: 8}[t]), "big", signed=True)
        if t in (0xD9, 0xDA, 0xDB):
            return self._str(self._uint({0xD9: 1, 0xDA: 2, 0xDB: 4}[t]))
        if t in (0xDC, 0xDD):
            return self._array(self._uint(2 if t == 0xDC else 4), open_containers)
        if t in (0xDE, 0xDF):
            return self._map(self._uint(2 if t == 0xDE else 4), open_containers)
        # 0xC1 (reserved) and every ext / fixext / timestamp type
        raise AnsParseError(f"unsupported MessagePack type 0x{t:02X}")


def decode_msgpack(data: bytes) -> Any:
    r = _Reader(data)
    obj = r.value(0)
    if r.p != len(data):
        raise AnsParseError("trailing data after the top-level value")
    return obj


# ---------------------------------------------------------------------------
# Snapshot model
# ---------------------------------------------------------------------------

@dataclass
class ReportedStream:
    entity_id: str
    entity_name: Optional[str]
    index: int
    direction: str                       # "output" | "input"
    stream_id: Optional[int] = None
    dest_mac: Optional[str] = None
    vlan_id: Optional[int] = None
    stream_format: Optional[int] = None  # AEM 64-bit stream format
    running: Optional[bool] = None
    redundant_streams: List[int] = field(default_factory=list)
    connection_state: Optional[str] = None
    connected_talker_entity: Optional[str] = None
    connected_talker_index: Optional[int] = None
    counters: Dict[str, int] = field(default_factory=dict)


@dataclass
class ReportedEntity:
    entity_id: str
    name: Optional[str]
    firmware: Optional[str]
    model_id: Optional[str]
    dump_version: Optional[int]
    supported: bool
    note: Optional[str] = None
    outputs: List[ReportedStream] = field(default_factory=list)
    inputs: List[ReportedStream] = field(default_factory=list)


@dataclass
class AvdeccSnapshot:
    source: Optional[str]
    dump_version: Optional[int]
    supported_version: bool
    entities: List[ReportedEntity] = field(default_factory=list)


def _get(obj, *path):
    """Tolerant nested lookup: None when any step is missing or has the wrong type."""
    for key in path:
        if isinstance(obj, dict) and key in obj:
            obj = obj[key]
        else:
            return None
    return obj


def _hex_id(value) -> Optional[int]:
    """'0x3CC0...' -> int. Returns None for null / malformed values."""
    if isinstance(value, str) and re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", value):
        return int(value, 16)
    return None


def _norm_mac(value) -> Optional[str]:
    return value.lower() if isinstance(value, str) and value else None


def _int_or_none(value) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _parse_streams(descs, entity_id: str, name: Optional[str], direction: str) -> List[ReportedStream]:
    out = []
    if not isinstance(descs, list):
        return out
    for pos, d in enumerate(descs):
        if not isinstance(d, dict):
            continue
        idx = _int_or_none(d.get("_index (informative)"))
        dyn = d.get("dynamic") if isinstance(d.get("dynamic"), dict) else {}
        info = dyn.get("stream_dynamic_info") if isinstance(dyn.get("stream_dynamic_info"), dict) else {}
        # Layouts seen in the wild: outputs wrap the values in {"counter_type", "counters": {...}}, inputs hold them directly
        raw_counters = dyn.get("counters")
        counters = (raw_counters.get("counters") if isinstance(raw_counters, dict) and isinstance(raw_counters.get("counters"), dict)
                    else raw_counters)
        s = ReportedStream(
            entity_id=entity_id, entity_name=name, index=idx if idx is not None else pos, direction=direction,
            stream_id=_hex_id(info.get("stream_id")),
            dest_mac=_norm_mac(info.get("stream_dest_mac")),
            vlan_id=_int_or_none(info.get("stream_vlan_id")),
            stream_format=_hex_id(dyn.get("stream_format")),
            running=dyn.get("stream_running") if isinstance(dyn.get("stream_running"), bool) else None,
            redundant_streams=[v for v in (_get(d, "static", "redundant_streams") or []) if _int_or_none(v) is not None]
            if isinstance(_get(d, "static", "redundant_streams"), list) else [],
            connection_state=dyn.get("connection_state") if isinstance(dyn.get("connection_state"), str) else None,
            counters={k: v for k, v in counters.items() if _int_or_none(v) is not None}
            if isinstance(counters, dict) else {},
        )
        talker = dyn.get("connected_talker")
        if isinstance(talker, dict):
            tid = talker.get("entity_id")
            # 0xFFFF... / 65535 are the AVDECC "not connected" markers
            if isinstance(tid, str) and _hex_id(tid) not in (None, 0xFFFFFFFFFFFFFFFF):
                s.connected_talker_entity = tid
                s.connected_talker_index = _int_or_none(talker.get("stream_index"))
        out.append(s)
    return out


def _parse_entity(e: dict) -> Optional[ReportedEntity]:
    entity_id = _get(e, "adp_information", "common", "entity_id")
    if not isinstance(entity_id, str):
        return None
    ed = _get(e, "entity_model", "entity_descriptor")
    dyn = _get(ed, "dynamic")
    if not isinstance(dyn, dict):
        dyn = {}
    name = dyn.get("entity_name") if isinstance(dyn.get("entity_name"), str) else None
    ent = ReportedEntity(
        entity_id=entity_id, name=name,
        firmware=dyn.get("firmware_version") if isinstance(dyn.get("firmware_version"), str) else None,
        model_id=e.get("entity_model_id") if isinstance(e.get("entity_model_id"), str) else None,
        dump_version=_int_or_none(e.get("dump_version")), supported=True,
    )
    if ent.dump_version != SUPPORTED_ENTITY_DUMP_VERSION:
        ent.supported = False
        ent.note = f"unsupported entity dump_version {ent.dump_version}"
        return ent

    # Only the active configuration describes the streams that actually exist
    cfgs = _get(ed, "configuration_descriptors")
    cur = _int_or_none(dyn.get("current_configuration"))
    cfg = None
    if isinstance(cfgs, list) and cur is not None:
        for pos, c in enumerate(cfgs):
            if isinstance(c, dict) and _int_or_none(c.get("_index (informative)")) == cur:
                cfg = c
                break
        else:
            if 0 <= cur < len(cfgs) and isinstance(cfgs[cur], dict):
                cfg = cfgs[cur]
    if cfg is None:
        ent.supported = False
        ent.note = "active configuration not found"
        return ent
    ent.outputs = _parse_streams(cfg.get("stream_output_descriptors"), entity_id, name, "output")
    ent.inputs = _parse_streams(cfg.get("stream_input_descriptors"), entity_id, name, "input")
    return ent


def parse_ans(data: bytes) -> AvdeccSnapshot:
    if data.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] == b"{":  # UTF-8 BOM 付きの JSON も対象
        # JSON テキストを MessagePack として読むと先頭の '{' が数値 123 になり、分かりにくいエラーになるため先に判定する
        raise AnsParseError("this looks like a JSON text dump; only the binary (MessagePack) .ans format is supported")
    root = decode_msgpack(data)
    if not isinstance(root, dict):
        raise AnsParseError("top-level value is not a map")
    version = _int_or_none(root.get("dump_version"))
    snap = AvdeccSnapshot(
        source=root.get("_dump_source (informative)") if isinstance(root.get("_dump_source (informative)"), str) else None,
        dump_version=version,
        supported_version=(version == SUPPORTED_DUMP_VERSION),
    )
    entities = root.get("entities")
    if not isinstance(entities, list):
        raise AnsParseError("'entities' is missing or not a list")
    for e in entities:
        if isinstance(e, dict):
            try:
                ent = _parse_entity(e)
            except (AttributeError, TypeError, KeyError, ValueError):
                # A structurally wrong entity must not take the whole dump (or the CLI) down
                ent = ReportedEntity(entity_id=str(_get(e, "adp_information", "common", "entity_id")), name=None,
                                     firmware=None, model_id=None, dump_version=None, supported=False,
                                     note="malformed entity structure")
            if ent is not None:
                snap.entities.append(ent)
    return snap


def load_ans(path: str) -> AvdeccSnapshot:
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_INPUT_BYTES + 1)
    except OSError as e:
        raise AnsParseError(f"cannot read file: {e.strerror or e}")
    if len(data) > MAX_INPUT_BYTES:
        raise AnsParseError(f"file is larger than {MAX_INPUT_BYTES // (1024 * 1024)} MiB")
    return parse_ans(data)
