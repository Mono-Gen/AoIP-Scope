import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import List, Dict, Optional

@dataclass
class PTPSyncStatus:
    current_gm: str = "Unknown"
    gm_changes: List[dict] = field(default_factory=list)
    sync_intervals: List[float] = field(default_factory=list)
    last_sync_ts: float = 0.0
    domain_number: int = 0
    gm_priority1: int = 255
    gm_priority2: int = 255
    gm_clock_class: int = 255
    gm_clock_accuracy: int = 0xFE # Unknown

class PTPAnalyzer:
    """
    Passive PTP v2 observer for offline PCAP analysis (IEEE 1588-2008).

    Scope and limitations:
      - Analyzes Sync and Announce messages only.
      - Clock offset and path delay (Follow_Up / Delay_Req / Delay_Resp exchange)
        cannot be measured from a passive PCAP capture, as the analyzer is not
        a PTP participant and cannot issue Delay_Req messages.
      - Health assessment is therefore indirect: Sync interval regularity and
        Grand Master identity/priority fields are used as proxy indicators.
    """
    def __init__(self):
        self.status = PTPSyncStatus()
        # 解析できた（34 バイト以上の）メッセージ数。UDP PTP が実際にあったかを表示側で判定するのに使う
        self.messages = 0

    def process_packet(self, pcap_ts: float, data: bytes):
        """Parse a PTP v2 message from raw UDP payload bytes."""
        if len(data) < 34: return
        self.messages += 1
        
        # PTP Header (34 bytes)
        msg_type = data[0] & 0x0F
        self.status.domain_number = data[4]
        
        if msg_type == 0:  # Sync
            if self.status.last_sync_ts > 0:
                interval = (pcap_ts - self.status.last_sync_ts) * 1000 # ms
                if interval < 2000:
                    self.status.sync_intervals.append(interval)
            self.status.last_sync_ts = pcap_ts

        elif msg_type == 11:  # Announce
            # Announce Body starts at offset 34
            # 34-43: originTimestamp (10)
            # 44-45: currentUtcOffset (2)
            # 46: reserved (1)
            # 47: gmPriority1 (1)
            # 48-51: gmClockQuality (4)
            # 52: gmPriority2 (1)
            # 53-60: gmIdentity (8)
            if len(data) >= 61:
                self.status.gm_priority1 = data[47]
                self.status.gm_clock_class = data[48]
                self.status.gm_clock_accuracy = data[49]
                self.status.gm_priority2 = data[52]
                
                gm_id = data[53:61].hex(':')
                if self.status.current_gm != gm_id:
                    if self.status.current_gm != "Unknown":
                        self.status.gm_changes.append({
                            "ts": pcap_ts,
                            "old": self.status.current_gm,
                            "new": gm_id
                        })
                    self.status.current_gm = gm_id

    def get_report(self) -> dict:
        intervals = self.status.sync_intervals
        avg_interval = sum(intervals) / len(intervals) if intervals else 0
        
        # 健全性は3値: None = PTP が1つも無く判定しない / False = 問題あり / True = 問題なし。
        # 以前は Announce が無くグランドマスター不明でも OK と出していたため、gPTP 側と同じく問題として扱う。
        issues = []
        if intervals and not (80 <= avg_interval <= 160):
            issues.append(f"average Sync interval {avg_interval:.1f} ms is outside 80-160 ms")
        if self.messages and self.status.current_gm == "Unknown":
            issues.append("no Announce seen (grandmaster unknown)")
        is_healthy = None if not self.messages else not issues
        # AES67 recommends domain 0, but ST 2059-2 etc. may use domain 127, so trigger warning only
        non_default_domain = self.status.domain_number != 0

        return {
            "issues": issues,
            "messages": self.messages,
            "current_gm": self.status.current_gm,
            "domain": self.status.domain_number,
            "non_default_domain": non_default_domain,  # True if warning (not a critical error)
            "gm_priority1": self.status.gm_priority1,
            "gm_priority2": self.status.gm_priority2,
            "gm_clock_class": self.status.gm_clock_class,
            "gm_clock_accuracy": hex(self.status.gm_clock_accuracy),
            "gm_changes_count": len(self.status.gm_changes),
            "avg_sync_interval_ms": round(avg_interval, 2),
            "is_healthy": is_healthy
        }


# ---------------------------------------------------------------------------
# gPTP (IEEE 802.1AS) — Ethernet 上の PTP（EtherType 0x88F7）。AVB/Milan のクロック
# ---------------------------------------------------------------------------

ETHERTYPE_GPTP = 0x88F7
ETHERTYPE_VLAN = 0x8100

# IEEE 1588 の messageType のうち 802.1AS が使うもの
GPTP_MSG_NAMES = {
    0x0: "Sync",
    0x2: "Pdelay_Req",
    0x3: "Pdelay_Resp",
    0x8: "Follow_Up",
    0xA: "Pdelay_Resp_Follow_Up",
    0xB: "Announce",
    0xC: "Signaling",
}
GPTP_MSG_SYNC = 0x0
# Pdelay 系はドメインに依らず常に domainNumber 0 で送られる（802.1AS-2020）ので、ドメイン判定に使わない
GPTP_PDELAY_TYPES = {0x2, 0x3, 0xA}
GPTP_MSG_FOLLOW_UP = 0x8
GPTP_MSG_ANNOUNCE = 0xB

# IEEE 802.1AS-2020 の majorSdoId（共通ヘッダ先頭オクテットの上位 4 ビット）。0 は 1588 の既定プロファイル
GPTP_MAJOR_SDO_ID = 1
PTP_HEADER_LEN = 34
# Announce 本体（IEEE 1588 / 802.1AS 共通）: originTimestamp(10) currentUtcOffset(2) reserved(1)
# priority1(1) clockQuality(4) priority2(1) grandmasterIdentity(8) stepsRemoved(2) timeSource(1)
# = ヘッダ込みで 64 バイト
GPTP_ANNOUNCE_MIN_LEN = 64

# Sync 送信間隔の許容範囲: 802.1AS-2020 は、Sync の送信間隔の 90% 以上が
# 2^currentLogSyncInterval 秒の ±30% に収まることを求めている
# （IEEE 802.1 WG 資料 60802-McCall-Time-Sync-Informative-Annex-0923 での引用による）
SYNC_INTERVAL_TOLERANCE = 0.30
SYNC_INTERVAL_MIN_FRACTION = 0.90

# GM 交代は件数をすべて数え、詳細はこの件数まで残す（長時間キャプチャでの肥大化を防ぐ）
GM_CHANGES_KEEP = 50


def gptp_l2_header_len(buf: bytes) -> Optional[int]:
    """gPTP フレームなら Ethernet(+VLAN) ヘッダ長、そうでなければ None。
    802.1AS は VLAN タグを付けない前提だが、タグ付きでも読めるようにしておく。"""
    if len(buf) < 14:
        return None
    etype = struct.unpack('>H', buf[12:14])[0]
    if etype == ETHERTYPE_VLAN:
        if len(buf) < 18:
            return None
        return 18 if struct.unpack('>H', buf[16:18])[0] == ETHERTYPE_GPTP else None
    return 14 if etype == ETHERTYPE_GPTP else None


class _IntervalStats:
    """メッセージ間隔の統計。長時間キャプチャでもメモリが増えないよう、値は残さず集計だけ持つ。"""

    def __init__(self):
        self.last_ts: Optional[float] = None
        self.count = 0          # 受けたメッセージ数
        self.n = 0              # 間隔の数
        self.total_ms = 0.0
        self.min_ms: Optional[float] = None
        self.max_ms: Optional[float] = None
        self.n_nominal = 0      # 公称値が分かっていた間隔の数（±30% 判定の分母）
        self.within = 0         # 公称値の ±30% に収まった間隔の数

    def add(self, ts: float, nominal_ms: Optional[float]):
        self.count += 1
        if self.last_ts is not None:
            iv = (ts - self.last_ts) * 1000.0
            self.n += 1
            self.total_ms += iv
            self.min_ms = iv if self.min_ms is None else min(self.min_ms, iv)
            self.max_ms = iv if self.max_ms is None else max(self.max_ms, iv)
            if nominal_ms:
                self.n_nominal += 1
                if abs(iv - nominal_ms) <= nominal_ms * SYNC_INTERVAL_TOLERANCE:
                    self.within += 1
        self.last_ts = ts

    def avg_ms(self) -> Optional[float]:
        return self.total_ms / self.n if self.n else None


def _log_interval_ms(log_interval: int) -> Optional[float]:
    """logMessageInterval（2 を底とする秒の対数）をミリ秒にする。
    127 (0x7F) は「間隔を規定しない」の意味。現実的でない値も公称値なしとして扱う。"""
    if log_interval == 127 or not -10 <= log_interval <= 10:
        return None
    return (2.0 ** log_interval) * 1000.0


class GPTPAnalyzer:
    """
    Passive gPTP (IEEE 802.1AS) observer for Layer-2 PTP frames (EtherType 0x88F7).

    UDP の PTP（PTPAnalyzer）とは別に集計する。
      - Announce: grandmasterIdentity / priority1 / priority2 / clockClass / clockAccuracy /
        offsetScaledLogVariance / stepsRemoved / timeSource を読み、告げられた GM の交代を時刻順に追う。
        起動直後は各機器が自分を GM として Announce し、BMCA で負けるとスレーブになって Announce を
        止める。この収束も GM の交代として数える（送信元ごとの最後の値を比べると、黙った機器の
        古い自己申告が残って食い違いと誤認するため、比べない）。
      - Sync / Follow_Up: 送信ポートごとに間隔を測り、ヘッダの logMessageInterval（公称値）と比べる。
      - Pdelay 系は件数のみ。時刻オフセットやリンク遅延は受動キャプチャでは測れない。
    """

    def __init__(self):
        self.frames = 0                       # 0x88F7 フレームの総数
        self.non_gptp_frames = 0              # majorSdoId が 802.1AS 以外（1588 の L2 プロファイルなど）
        self.malformed_frames = 0             # 短すぎる / PTPv2 でない / messageLength がフレームを超える
        self.messages: Counter = Counter()    # メッセージ種別名 -> 件数
        self.domain: Optional[int] = None
        self.domains: Counter = Counter()
        self.current_gm = "Unknown"
        self.gm_info: Optional[dict] = None   # 最後に見た Announce の GM 情報
        self.gm_changes_count = 0
        self.gm_changes: List[dict] = []
        self.gm_announces: Counter = Counter()  # GM ID -> その GM を告げた Announce の件数
        self._sync: Dict[str, _IntervalStats] = {}
        self._follow_up: Dict[str, _IntervalStats] = {}
        self._nominal_sync_ms: Dict[str, Optional[float]] = {}
        self._two_step: Dict[str, bool] = {}

    @staticmethod
    def _port_identity(data: bytes) -> str:
        # sourcePortIdentity: clockIdentity(8) + portNumber(2)（ヘッダのオフセット 20〜29）
        return f"{data[20:28].hex(':')}/{struct.unpack('>H', data[28:30])[0]}"

    def process_packet(self, pcap_ts: float, data: bytes):
        """Ethernet ヘッダを除いた gPTP メッセージを 1 つ処理する。"""
        self.frames += 1
        if len(data) < PTP_HEADER_LEN or (data[1] & 0x0F) != 2:
            self.malformed_frames += 1
            return
        if (data[0] >> 4) != GPTP_MAJOR_SDO_ID:
            self.non_gptp_frames += 1
            return
        msg_len = struct.unpack('>H', data[2:4])[0]
        # Ethernet の最小フレーム長に満たない分のパディングが後ろに付くので、messageLength で切り詰める
        if msg_len < PTP_HEADER_LEN or msg_len > len(data):
            self.malformed_frames += 1
            return
        data = data[:msg_len]

        msg_type = data[0] & 0x0F
        self.messages[GPTP_MSG_NAMES.get(msg_type, f"Reserved(0x{msg_type:X})")] += 1
        if msg_type not in GPTP_PDELAY_TYPES:
            self.domain = data[4]
            self.domains[data[4]] += 1
        port = self._port_identity(data)
        log_interval = struct.unpack('b', data[33:34])[0]

        if msg_type == GPTP_MSG_SYNC:
            nominal = _log_interval_ms(log_interval)
            self._nominal_sync_ms[port] = nominal
            # twoStepFlag は flagField 第 1 オクテット（オフセット 6）のビット 1
            self._two_step[port] = bool(data[6] & 0x02)
            self._sync.setdefault(port, _IntervalStats()).add(pcap_ts, nominal)
        elif msg_type == GPTP_MSG_FOLLOW_UP:
            # 2 ステップ方式では Sync 1 回ごとに Follow_Up が 1 回出るので、公称値は Sync と同じ
            self._follow_up.setdefault(port, _IntervalStats()).add(pcap_ts, _log_interval_ms(log_interval))
        elif msg_type == GPTP_MSG_ANNOUNCE:
            if len(data) < GPTP_ANNOUNCE_MIN_LEN:
                self.malformed_frames += 1
                return
            gm_id = data[53:61].hex(':')
            self.gm_info = {
                "priority1": data[47],
                "clock_class": data[48],
                "clock_accuracy": data[49],
                "offset_scaled_log_variance": struct.unpack('>H', data[50:52])[0],
                "priority2": data[52],
                "steps_removed": struct.unpack('>H', data[61:63])[0],
                "time_source": data[63],
                "sender": port,
            }
            self.gm_announces[gm_id] += 1
            old = self.current_gm
            if old != "Unknown" and old != gm_id:
                self.gm_changes_count += 1
                if len(self.gm_changes) < GM_CHANGES_KEEP:
                    self.gm_changes.append({"ts": pcap_ts, "sender": port, "old": old, "new": gm_id})
            self.current_gm = gm_id

    @staticmethod
    def _r(v: Optional[float]) -> Optional[float]:
        return round(v, 3) if v is not None else None

    def get_report(self) -> dict:
        senders = []
        issues = []
        for port, st in self._sync.items():
            fu = self._follow_up.get(port)
            nominal = self._nominal_sync_ms.get(port)
            within_pct = round(st.within / st.n_nominal * 100, 1) if st.n_nominal else None
            senders.append({
                "port": port,
                "sync_count": st.count,
                "two_step": self._two_step.get(port, False),
                "nominal_interval_ms": self._r(nominal),
                "avg_sync_interval_ms": self._r(st.avg_ms()),
                "min_sync_interval_ms": self._r(st.min_ms),
                "max_sync_interval_ms": self._r(st.max_ms),
                "within_tolerance_pct": within_pct,
                "follow_up_count": fu.count if fu else 0,
                "avg_follow_up_interval_ms": self._r(fu.avg_ms()) if fu else None,
            })
            if within_pct is not None and within_pct < SYNC_INTERVAL_MIN_FRACTION * 100:
                issues.append(f"Sync from {port}: only {within_pct}% of intervals within "
                              f"±{int(SYNC_INTERVAL_TOLERANCE * 100)}% of the advertised interval")
            if self._two_step.get(port) and not (fu and fu.count):
                issues.append(f"Sync from {port} is two-step but no Follow_Up was seen")
        senders.sort(key=lambda s: -s["sync_count"])

        gptp_msgs = sum(self.messages.values())
        if self.frames and not gptp_msgs:
            issues.append(f"no 802.1AS message could be decoded ({self.non_gptp_frames:,} non-802.1AS, "
                          f"{self.malformed_frames:,} malformed)")
        if gptp_msgs:
            # 短すぎて読めなかった Announce は「見えた」に数えない
            if self.gm_info is None:
                issues.append("no valid Announce seen (grandmaster unknown)")
            if not self.messages.get("Sync"):
                issues.append("no Sync seen")
        if len(self.domains) > 1:
            issues.append(f"more than one domain seen: {', '.join(str(d) for d in sorted(self.domains))}")

        gm = self.gm_info or {}
        main = senders[0] if senders else {}
        return {
            "frames": self.frames,
            "messages": dict(sorted(self.messages.items())),
            "non_gptp_frames": self.non_gptp_frames,
            "malformed_frames": self.malformed_frames,
            "domain": self.domain,
            "current_gm": self.current_gm,
            "gm_priority1": gm.get("priority1"),
            "gm_priority2": gm.get("priority2"),
            "gm_clock_class": gm.get("clock_class"),
            "gm_clock_accuracy": hex(gm["clock_accuracy"]) if gm else None,
            "gm_offset_scaled_log_variance": hex(gm["offset_scaled_log_variance"]) if gm else None,
            "steps_removed": gm.get("steps_removed"),
            "time_source": hex(gm["time_source"]) if gm else None,
            "announce_sender": gm.get("sender"),
            "gms_seen": [{"gm": g, "announces": n} for g, n in self.gm_announces.most_common()],
            "gm_changes_count": self.gm_changes_count,
            "gm_changes": self.gm_changes,
            "sync_senders": senders,
            # 代表値: Sync を最も多く送ったポートのもの
            "avg_sync_interval_ms": main.get("avg_sync_interval_ms"),
            "nominal_sync_interval_ms": main.get("nominal_interval_ms"),
            "avg_follow_up_interval_ms": main.get("avg_follow_up_interval_ms"),
            "health_issues": issues,
            # gPTP フレームが 1 つも無いキャプチャでは判定しない（None）
            "is_healthy": (not issues) if self.frames else None,
        }
