"""
キャプチャ内の全パケットを種類別に数える（インベントリ出力用）。

解析本体（PcapAnalyzer の各ハンドラ）の分岐とは独立に、ヘッダだけを見て数える。
ここで数えた値は解析結果を変えない。
"""
import struct
from typing import Dict, Optional

# EtherType の表示名（IEEE 公開の割り当て）
ETHERTYPE_NAMES = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x86DD: "IPv6",
    0x22F0: "AVTP",
    0x22EA: "MSRP",
    0x88F5: "MVRP",
    0x88F6: "MMRP",
    0x88F7: "gPTP / PTP over Ethernet",
    0x88CC: "LLDP",
    0x8809: "Slow Protocols (LACP)",
    0x893A: "IEEE 1905.1",
    0x88A8: "802.1ad S-tag (QinQ, inner not decoded)",
    0x8100: "802.1Q double tag (inner not decoded)",
}

LINKTYPE_ETHERNET = 1  # pcap / pcapng の LINKTYPE_ETHERNET

# IEEE 802.3: Type/Length フィールドが 1500 (0x05DC) 以下なら長さ、0x0600 以上なら EtherType
ETHERTYPE_8023_MAX_LENGTH = 0x05DC
LLC_8023 = -1  # 802.3 長さフィールドのフレームをまとめて数えるためのキー（実在の EtherType と重ならない値）

# AVTP subtype の表示名（IEEE 1722-2016 Table 6）
AVTP_SUBTYPE_NAMES = {
    0x00: "IEC 61883/IIDC",
    0x01: "MMA stream",
    0x02: "AAF",
    0x03: "CVF",
    0x04: "CRF",
    0x05: "TSCF",
    0x06: "SVF",
    0x07: "RVF",
    0x6E: "AEF continuous",
    0x6F: "VSF stream",
    0x7F: "EF stream",
    0x82: "NTSCF",
    0xEC: "ESCF",
    0xED: "EECF",
    0xEE: "AEF discrete",
    0xFA: "ADP",
    0xFB: "AECP",
    0xFC: "ACMP",
    0xFE: "MAAP",
    0xFF: "EF control",
}

IP_PROTO_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP"}


def classify_udp(sport: int, dport: int) -> str:
    """UDP の用途を宛先ポート（無ければ送信元ポート）から推定する。RTP の判定は解析本体が行うので、ここでは扱わない。"""
    for port in (dport, sport):
        if port in (319, 320):
            return "PTP (319/320)"
        if port == 9875:
            return "SAP (9875)"
        if port == 5353:
            return "mDNS (5353)"
        if 14336 <= port <= 15359:
            return "Dante unicast audio (14336-15359)"
        if 8700 <= port <= 8708 or port in (4440, 4444, 4455, 8800):
            return "Dante control"
    return "Other UDP"


class TrafficCensus:
    # 送信元 MAC を個別に覚える上限。巨大なキャプチャでメモリを使い過ぎないため。超えた分は件数だけ数える。
    MAX_SOURCES = 1000
    # 1つの MAC について覚える IPv4 アドレスの上限
    MAX_IPS_PER_SOURCE = 4

    def __init__(self):
        self.packets = 0
        self.bytes = 0
        self.first_ts: Optional[float] = None
        self.last_ts: Optional[float] = None
        self.linktype: int = LINKTYPE_ETHERNET  # 解析器がファイルヘッダから設定する
        self.too_short = 0                      # Ethernet ヘッダにも満たないフレーム
        self.ip_fragments = 0                   # 2つ目以降の IPv4 断片（UDP の用途は判定できない）
        self.vlan_tagged = 0
        self.ethertypes: Dict[int, int] = {}
        self.avtp_subtypes: Dict[int, int] = {}
        self.ip_protocols: Dict[int, int] = {}
        self.udp_kinds: Dict[str, int] = {}
        # 送信元 MAC -> {"packets": int, "ipv4": [str, ...]}
        self.sources: Dict[str, dict] = {}
        self.sources_overflow_packets = 0       # 上限を超えた MAC から来たパケット数
        self.sources_overflow_macs = 0          # 上限を超えて個別に覚えられなかった MAC の概数（初回出現時に数える）
        self._overflow_seen = set()             # 上限超えの MAC の重複計上を防ぐ（MAC 文字列だけを持つので小さい）

    @staticmethod
    def _inc(d: dict, key, n: int = 1):
        d[key] = d.get(key, 0) + n

    def add(self, ts: float, buf: bytes):
        self.packets += 1
        self.bytes += len(buf)
        if self.first_ts is None or ts < self.first_ts:
            self.first_ts = ts
        if self.last_ts is None or ts > self.last_ts:
            self.last_ts = ts
        if self.linktype != LINKTYPE_ETHERNET:
            # Ethernet 以外（raw IP、Linux SLL など）はヘッダの位置が違う。誤った内訳や架空の MAC を出さないよう総数だけ数える
            return
        if len(buf) < 14:
            self.too_short += 1
            return

        src = buf[6:12].hex(":")
        entry = self.sources.get(src)
        if entry is None and len(self.sources) < self.MAX_SOURCES:
            entry = self.sources[src] = {"packets": 0, "ipv4": []}
        if entry is not None:
            entry["packets"] += 1
        else:
            self.sources_overflow_packets += 1
            if len(self._overflow_seen) < self.MAX_SOURCES * 10:
                if src not in self._overflow_seen:
                    self._overflow_seen.add(src)
                    self.sources_overflow_macs += 1

        etype = struct.unpack(">H", buf[12:14])[0]
        off = 14
        if etype == 0x8100 and len(buf) < 18:
            # タグの途中で切れたフレーム。二重タグと誤表示しないよう「短すぎる」に数える
            self.too_short += 1
            return
        if etype == 0x8100:
            self.vlan_tagged += 1
            etype = struct.unpack(">H", buf[16:18])[0]
            off = 18
        if etype <= ETHERTYPE_8023_MAX_LENGTH:
            # 1500 以下は EtherType ではなく IEEE 802.3 の長さフィールド（LLC フレーム: STP など）。長さごとに分けず1行にまとめる
            etype = LLC_8023
        self._inc(self.ethertypes, etype)

        if etype == 0x22F0 and len(buf) > off:
            self._inc(self.avtp_subtypes, buf[off])
        elif etype == 0x0800 and len(buf) >= off + 20 and (buf[off] >> 4) == 4:
            ihl = (buf[off] & 0x0F) * 4
            proto = buf[off + 9]
            self._inc(self.ip_protocols, proto)
            if entry is not None and len(entry["ipv4"]) < self.MAX_IPS_PER_SOURCE:
                ip = ".".join(str(b) for b in buf[off + 12:off + 16])
                if ip not in entry["ipv4"]:
                    entry["ipv4"].append(ip)
            frag_offset = struct.unpack(">H", buf[off + 6:off + 8])[0] & 0x1FFF
            if frag_offset:
                # 2つ目以降の断片には UDP ヘッダが無い。ペイロードをポート番号と読み違えないよう別に数える
                self.ip_fragments += 1
                return
            if proto == 17 and ihl >= 20 and len(buf) >= off + ihl + 4:
                sport, dport = struct.unpack(">HH", buf[off + ihl:off + ihl + 4])
                self._inc(self.udp_kinds, classify_udp(sport, dport))
