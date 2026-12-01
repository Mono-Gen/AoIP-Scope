import struct
from dataclasses import dataclass
from typing import Optional

ETHERTYPE_AVTP = 0x22F0
ETHERTYPE_VLAN = 0x8100
AVTP_SUBTYPE_AAF = 0x02

# IEEE 1722-2016 Table 18: nominal sample rate (nsr) -> Hz
AAF_NSR_HZ = {
    0x1: 8000, 0x2: 16000, 0x3: 32000, 0x4: 44100, 0x5: 48000,
    0x6: 88200, 0x7: 96000, 0x8: 176400, 0x9: 192000, 0xA: 24000,
}

# IEEE 1722-2016 Table 19: AAF format -> engine encoding name
AAF_FORMAT_ENCODING = {
    0x2: "INT32",
    0x3: "INT24",
    0x4: "INT16",
}

AAF_HEADER_LEN = 24


@dataclass
class AafPacket:
    stream_id: int
    seq: int                  # 8-bit sequence number (wraps at 256)
    timestamp_valid: bool
    avtp_timestamp: int       # 32-bit, nanoseconds (wraps every ~4.29 s)
    format: int
    nsr: int
    channels: int
    bit_depth: int
    data_len: int
    payload: bytes
    payload_rel_offset: int   # payload start relative to the AVTP header start


class AvtpParser:
    @staticmethod
    def l2_header_len(buf: bytes) -> Optional[int]:
        """Return the Ethernet(+VLAN) header length if the frame carries AVTP, else None."""
        if len(buf) < 14:
            return None
        etype = struct.unpack('>H', buf[12:14])[0]
        if etype == ETHERTYPE_VLAN:
            if len(buf) < 18:
                return None
            etype = struct.unpack('>H', buf[16:18])[0]
            return 18 if etype == ETHERTYPE_AVTP else None
        return 14 if etype == ETHERTYPE_AVTP else None

    @staticmethod
    def vlan_info(buf: bytes):
        """Return (vlan_id, pcp) of the outer 802.1Q tag, or (None, None)."""
        if len(buf) >= 18 and struct.unpack('>H', buf[12:14])[0] == ETHERTYPE_VLAN:
            tci = struct.unpack('>H', buf[14:16])[0]
            return tci & 0x0FFF, tci >> 13
        return None, None

    @staticmethod
    def truncated_aaf_stream_id(avtp: bytes) -> Optional[int]:
        """ヘッダは正しい AAF だが、ペイロードがキャプチャ長（snaplen）で切れている場合にその Stream ID を返す。
        parse_aaf が None を返した理由を利用者に示すためだけに使う。"""
        if (len(avtp) < AAF_HEADER_LEN or avtp[0] != AVTP_SUBTYPE_AAF
                or not avtp[1] & 0x80 or (avtp[1] >> 4) & 0x07 != 0):
            return None
        data_len = struct.unpack('>H', avtp[20:22])[0]
        if len(avtp) - AAF_HEADER_LEN >= data_len:
            return None
        return struct.unpack('>Q', avtp[4:12])[0]

    @staticmethod
    def parse_aaf(avtp: bytes) -> Optional[AafPacket]:
        """Parse an AAF PCM stream PDU (IEEE 1722-2016 section 7). Returns None if it is not a valid AAF PDU."""
        if len(avtp) < AAF_HEADER_LEN or avtp[0] != AVTP_SUBTYPE_AAF:
            return None
        sv = bool(avtp[1] & 0x80)
        if not sv:  # stream_id is only valid when sv=1
            return None
        version = (avtp[1] >> 4) & 0x07
        if version != 0:
            return None

        fmt = avtp[16]
        nsr = avtp[17] >> 4
        channels = ((avtp[17] & 0x03) << 8) | avtp[18]
        data_len = struct.unpack('>H', avtp[20:22])[0]
        payload = avtp[AAF_HEADER_LEN:AAF_HEADER_LEN + data_len]
        if len(payload) < data_len:  # truncated capture
            return None

        return AafPacket(
            stream_id=struct.unpack('>Q', avtp[4:12])[0],
            seq=avtp[2],
            timestamp_valid=bool(avtp[1] & 0x01),
            avtp_timestamp=struct.unpack('>I', avtp[12:16])[0],
            format=fmt,
            nsr=nsr,
            channels=channels,
            bit_depth=avtp[19],
            data_len=data_len,
            payload=payload,
            payload_rel_offset=AAF_HEADER_LEN,
        )
