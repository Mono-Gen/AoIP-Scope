import dpkt
import socket
import struct
import os
import hashlib
from typing import Dict, List, Tuple
try:
    from backend.models.stream import AudioStream, StreamMetadata, PacketInfo
    from .sdp_parser import SdpParser
    from .ptp_analyzer import PTPAnalyzer, GPTPAnalyzer, gptp_l2_header_len
    from .mdns_parser import MDNSParser
    from .heuristic_analyzer import HeuristicAnalyzer
    from .igmp_analyzer import IGMPAnalyzer
    from .payload_analyzer import PayloadAnalyzer
    from .avtp_parser import AvtpParser, AAF_NSR_HZ, AAF_FORMAT_ENCODING
    from .traffic_census import TrafficCensus
    from . import timestamp_quality
except ImportError:
    from models.stream import AudioStream, StreamMetadata, PacketInfo
    from engine.sdp_parser import SdpParser
    from engine.ptp_analyzer import PTPAnalyzer, GPTPAnalyzer, gptp_l2_header_len
    from engine.mdns_parser import MDNSParser
    from engine.heuristic_analyzer import HeuristicAnalyzer
    from engine.igmp_analyzer import IGMPAnalyzer
    from engine.payload_analyzer import PayloadAnalyzer
    from engine.avtp_parser import AvtpParser, AAF_NSR_HZ, AAF_FORMAT_ENCODING
    from engine.traffic_census import TrafficCensus
    from engine import timestamp_quality

class _AvtpPdu:
    """RTP-compatible view of an AVTP PDU so that _analyze_packet_timing can be shared."""
    HEADER_LEN = 24

    def __init__(self, seq, ts, data):
        self.seq = seq
        self.ts = ts
        self.data = data

    def __len__(self):
        return len(self.data) + self.HEADER_LEN

class PcapAnalyzer:
    def __init__(self, pcap_path: str, progress_cb=None):
        self.pcap_path = pcap_path
        self.progress_cb = progress_cb
        self.streams: Dict[int, AudioStream] = {}
        self.sap_configs: Dict[str, StreamMetadata] = {}
        self.ptp = PTPAnalyzer()
        # gPTP (IEEE 802.1AS, L2)。UDP の PTP とは別に集計する
        self.gptp = GPTPAnalyzer()
        self.mdns = MDNSParser()
        self.igmp = IGMPAnalyzer()
        # 全パケットの種類別件数（インベントリ出力用）
        self.census = TrafficCensus()
        # ファイルを最後まで読めなかった理由（None = 最後まで読めた）
        self.read_error = None
        # 読み込み後の集計（帯域・ペイロード検査など）で起きたエラー（None = 問題なし）
        self.analysis_error = None
        # AVB/Milan: per-stream state for unwrapping the 8-bit sequence and the 32-bit ns timestamp
        self._avtp_state: Dict[int, dict] = {}
        # AVTP audio streams that were seen but cannot be decoded: stream_id -> reason
        self.avtp_skipped: Dict[int, str] = {}
        # AVTP 処理中に起きた想定外の例外: "型: メッセージ" -> 件数
        self.avtp_errors: Dict[str, int] = {}
        # AVTP 以外のパケット処理で起きた例外: "場所: 型: メッセージ" -> 件数
        self.packet_errors: Dict[str, int] = {}
        self.total_size = os.path.getsize(pcap_path) if os.path.exists(pcap_path) else 0

    def run(self):
        """Automatically identify and analyze PCAP or PCAPNG"""
        if not os.path.exists(self.pcap_path): return
        
        try:
            with open(self.pcap_path, 'rb') as f:
                header = f.read(24)
                if len(header) < 24: return
                magic = struct.unpack("<I", header[:4])[0]

                # PCAPNG check
                if magic == 0x0A0D0D0A:
                    self._run_pcapng(f)
                else:
                    self._run_pcap_manual(f, magic)
        except Exception as e:
            # 途中で読めなくなっても、読めた分の解析結果は出す。理由は記録してインベントリ等に表示する
            self.read_error = str(e) or type(e).__name__
            print(f"Critical error reading PCAP: {e}")
        try:
            self._post_process()
        except Exception as e:
            self.analysis_error = str(e) or type(e).__name__
            print(f"Critical error analyzing PCAP: {e}")

    def _post_process(self):
        """Post-analysis: mDNS verification and heuristic analysis"""
        for ssrc, stream in self.streams.items():
            meta = stream.metadata
            if meta.src_ip in self.mdns.dante_devices:
                meta.protocol = "Dante"
                if not meta.session_name:
                    meta.session_name = self.mdns.dante_devices[meta.src_ip]["name"]
            
            is_avb = meta.protocol.startswith("AVB")

            # If detailed format info via SDP is available in SAP (even if it arrived later)
            if is_avb:
                pass  # Format comes from the AAF header; never infer it heuristically
            elif meta.dst_ip in self.sap_configs:
                s = self.sap_configs[meta.dst_ip]
                meta.session_name, meta.channels, meta.sample_rate = s.session_name, s.channels, s.sample_rate
                meta.encoding, meta.ptime, meta.payload_type = s.encoding, s.ptime, s.payload_type
                meta.clock_domain, meta.ts_refclk, meta.mediaclk = s.clock_domain, s.ts_refclk, s.mediaclk
            else:
                HeuristicAnalyzer.analyze(stream)
            
            # Payload health analysis
            PayloadAnalyzer.analyze(stream, self)

            # 1. QoS (DSCP) verification
            meta.qos_compliant = True
            meta.qos_alerts = []
            
            DSCP_EF = 46      # Expedited Forwarding (AES67/Dante Audio Recommended)
            DSCP_AF41 = 34    # Assured Forwarding 41 (AES67 Alternative Audio)
            
            if "Dante" in meta.protocol:
                if meta.dscp != DSCP_EF:
                    meta.qos_compliant = False
                    meta.qos_alerts.append(f"Dante Audio DSCP ({meta.dscp}) is not EF (46)")
            elif meta.protocol == "AES67":
                if meta.dscp not in (DSCP_EF, DSCP_AF41):
                    meta.qos_compliant = False
                    meta.qos_alerts.append(f"AES67 Audio DSCP ({meta.dscp}) is not EF (46) or AF41 (34)")
            elif is_avb:
                # AVB/Milan uses 802.1Q PCP, not DSCP: SR class A = 3, SR class B = 2
                if meta.pcp is None:
                    meta.qos_compliant = False
                    meta.qos_alerts.append("AVB stream is not VLAN-tagged (no PCP)")
                elif meta.pcp not in (2, 3):
                    meta.qos_compliant = False
                    meta.qos_alerts.append(f"AVB Audio PCP ({meta.pcp}) is not 3 (class A) or 2 (class B)")

            # 2. Bandwidth (Mbps) and packet rate (pps) calculation
            avg_bandwidth_mbps = 0.0
            avg_packet_rate_pps = 0.0
            
            if len(stream.packets) >= 2:
                duration = stream.packets[-1].pcap_ts - stream.packets[0].pcap_ts
                if duration > 0:
                    # Sum packet sizes: header overhead + payload length
                    # IP/UDP/RTP = 40 bytes (L3 and up); AVB = AVTP header 24 bytes + Ethernet(+VLAN tag) 14/18 bytes
                    overhead = 24 + (18 if meta.vlan_id is not None else 14) if is_avb else 40
                    total_bytes = sum(p.payload_len + overhead for p in stream.packets)
                    avg_bandwidth_mbps = (total_bytes * 8) / (duration * 1_000_000)
                    avg_packet_rate_pps = len(stream.packets) / duration
            
            stream.stats["avg_bandwidth_mbps"] = round(avg_bandwidth_mbps, 3)
            stream.stats["avg_packet_rate_pps"] = round(avg_packet_rate_pps, 1)
            # 帯域の数え方はプロトコルで異なり、そのままでは比べられないので基準を明記する。
            # 過去の版と数値を変えないため、計算方法そのものは変えない。
            stream.stats["bandwidth_basis"] = "L2" if is_avb else "L3"
            # 3. キャプチャ時刻がホストでまとめ打ちされていないか（されていれば Jitter は当てにならない）
            stream.stats["timestamp_quality"] = timestamp_quality.assess(
                [p.pcap_ts for p in stream.packets], meta.ptime)

    def _run_pcapng(self, f):
        f.seek(0)
        pcap = dpkt.pcapng.Reader(f)
        self.census.linktype = pcap.datalink()
        for ts, buf in pcap:
            # dpkt.pcapng reads blocks and yields packet payload.
            # f.tell() is exactly at the end of the current block.
            # PCAPNG packet blocks end with payload (padded to 32-bit) and a 4-byte footer.
            cap_len = len(buf)
            padded_len = (cap_len + 3) & ~3
            absolute_offset = f.tell() - 4 - padded_len
            
            self._process_packet(ts, buf, absolute_offset)
            if self.progress_cb: self.progress_cb(f.tell(), self.total_size)

    def _run_pcap_manual(self, f, magic):
        # magic はリトルエンディアンとして読んでいる。ファイルがリトルエンディアンなら本来の値
        # (0xA1B2C3D4 / ナノ秒版 0xA1B23C4D) に、ビッグエンディアンならバイトが逆順の値に見える。
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            endian = '<'
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            endian = '>'
        else:
            # pcap でも pcapng でもないファイルを推測で読み進めると、でたらめな結果になるので読まない
            self.read_error = f"not a pcap/pcapng file (unknown magic 0x{magic:08X})"
            return
        nano_ts = magic in (0xA1B23C4D, 0x4D3CB2A1)  # nanosecond精度PCAP
        f.seek(20)
        # グローバルヘッダの最後の 4 バイトがリンク種別（下位 16 bit。上位は FCS 情報等）
        self.census.linktype = struct.unpack(f"{endian}I", f.read(4))[0] & 0xFFFF
        f.seek(24) # Skip PCAP global header
        while True:
            pkt_hdr_start = f.tell()
            pkt_header = f.read(16)
            if len(pkt_header) < 16:
                if pkt_header:
                    self.read_error = "the file ends in the middle of a packet header (truncated capture)"
                break
            ts_sec, ts_usec, incl_len, _ = struct.unpack(f"{endian}IIII", pkt_header)
            ts = ts_sec + (ts_usec / 1e9 if nano_ts else ts_usec / 1e6)
            buf = f.read(incl_len)
            if len(buf) < incl_len:
                self.read_error = "the file ends in the middle of a packet (truncated capture)"
                break
            self._process_packet(ts, buf, pkt_hdr_start + 16)
            if self.progress_cb: self.progress_cb(f.tell(), self.total_size)

    def _process_packet(self, ts: float, buf: bytes, offset: int):
        try:
            # IGMP の経過時間はキャプチャ全体の開始時刻から測る
            self.igmp.note_packet(ts)
            # インベントリ用の件数（解析結果には影響しない）
            self.census.add(ts, buf)
            if len(buf) < 14: return

            # Layer 2: AVTP (AVB/Milan) is not IP based
            l2_len = AvtpParser.l2_header_len(buf)
            if l2_len is not None:
                self._handle_avtp(ts, buf, l2_len, offset)
                return

            # Layer 2: gPTP (IEEE 802.1AS, EtherType 0x88F7)
            l2_len = gptp_l2_header_len(buf)
            if l2_len is not None:
                self.gptp.process_packet(ts, buf[l2_len:])
                return

            eth = dpkt.ethernet.Ethernet(buf)
            
            vlan_id = None
            ip_data = None

            # Layer 2: Ethernet / VLAN
            if eth.type == dpkt.ethernet.ETH_TYPE_8021Q:
                # [Dst(6)] [Src(6)] [0x8100(2)] [TCI(2)] [Type(2)]
                tci = struct.unpack('>H', buf[14:16])[0]
                vlan_id = tci & 0x0FFF
                next_type = struct.unpack('>H', buf[16:18])[0]
                if next_type == dpkt.ethernet.ETH_TYPE_IP:
                    ip_data = dpkt.ip.IP(buf[18:])
            elif eth.type == dpkt.ethernet.ETH_TYPE_IP:
                ip_data = eth.data
            else:
                # Raw IP packet (e.g. from some tunnels)
                if (buf[0] >> 4) == 4:
                    ip_data = dpkt.ip.IP(buf)

            if not isinstance(ip_data, dpkt.ip.IP): return
            self.igmp.note_ipv4()
            
            # Layer 3: IP / IGMP
            if ip_data.p == dpkt.ip.IP_PROTO_IGMP:
                self.igmp.process_packet(ts, ip_data.src, bytes(ip_data.data))
                return

            # Layer 3: IP / UDP
            if ip_data.p != dpkt.ip.IP_PROTO_UDP: return
            
            udp = None
            if isinstance(ip_data.data, dpkt.udp.UDP):
                udp = ip_data.data
            else:
                try: udp = dpkt.udp.UDP(ip_data.data)
                except Exception as e:
                    self._record_packet_error("UDP header", e)
                    return

            src_mac = eth.src.hex(':')
            dst_mac = eth.dst.hex(':')
            dscp = ip_data.tos >> 2
            ttl = ip_data.ttl

            # SAP/SDP (Port 9875)
            if udp.dport == 9875:
                self._handle_sap(udp.data)

            # PTP (Port 319, 320)
            elif udp.dport in (319, 320):
                self.ptp.process_packet(ts, udp.data)

            # mDNS (Port 5353)
            elif udp.dport == 5353:
                self.mdns.process_packet(ip_data.src, udp.data)            # Dante Unicast Audio (Port in 14336-15359, starts with 02 00)
            elif (14336 <= udp.dport <= 15359 and len(udp.data) >= 10 and 
                  udp.data[:2] == b'\x02\x00'):
                rtp_packet_rel_offset = len(buf) - len(udp.data)
                self._handle_dante_unicast(ts, udp.data, socket.inet_ntoa(ip_data.src), 
                                           socket.inet_ntoa(ip_data.dst), udp.dport, 
                                           offset + rtp_packet_rel_offset, src_mac, dst_mac, dscp, ttl, vlan_id)

            # RTP (Guess by header, exclude Dante Control and standard protocols)
            elif (len(udp.data) >= 12 and (udp.data[0] & 0xC0) == 0x80 and
                  udp.dport not in {319, 320, 5353, 5355, 137, 138, 53, 9875, 1900} and
                  udp.sport not in {319, 320, 5353, 5355, 137, 138, 53, 9875, 1900} and
                  not (8700 <= udp.sport <= 8800) and not (8700 <= udp.dport <= 8800)):
                
                # Check for valid dynamic Payload Type (96-127) for AES67/Dante
                pt = udp.data[1] & 0x7F
                if not (96 <= pt <= 127): return
                rtp_packet_rel_offset = len(buf) - len(udp.data)
                self._handle_rtp(ts, udp.data, socket.inet_ntoa(ip_data.src), 
                                socket.inet_ntoa(ip_data.dst), udp.dport, 
                                offset + rtp_packet_rel_offset, src_mac, dst_mac, dscp, ttl, vlan_id)
        except Exception as e:
            # 1パケットの異常で解析全体は止めないが、種類ごとの件数は残して表示する
            self._record_packet_error("packet", e)

    def _handle_sap(self, data):
        sdp_idx = data.find(b"v=0")
        if sdp_idx != -1:
            try:
                sdp_text = data[sdp_idx:].decode('utf-8', errors='ignore')
                meta = SdpParser.parse(sdp_text)
                self.sap_configs[meta.dst_ip] = meta
            except Exception as e:
                self._record_packet_error("SAP/SDP", e)

    PACKET_ERROR_KINDS_LIMIT = 20  # 記録する例外の種類の上限（メモリを際限なく使わないため）

    def _record_packet_error(self, context: str, e: Exception):
        """握りつぶしていた例外を「どこで・何が」ごとに数える。画面・レポート・インベントリに出す。"""
        key = f"{context}: {type(e).__name__}: {e}"[:200]
        if key in self.packet_errors or len(self.packet_errors) < self.PACKET_ERROR_KINDS_LIMIT:
            self.packet_errors[key] = self.packet_errors.get(key, 0) + 1

    def _handle_rtp(self, ts, rtp_buf, src_ip, dst_ip, dport, rtp_offset, src_mac, dst_mac, dscp, ttl, vlan_id):
        try:
            rtp = dpkt.rtp.RTP(rtp_buf)
            ssrc = rtp.ssrc
            
            # RTP padding removal: check P (padding) flag (bit 5 of first byte)
            has_padding = bool(rtp_buf[0] & 0x20)
            if has_padding and len(rtp.data) > 0:
                padding_len = rtp.data[-1]
                if 0 < padding_len <= len(rtp.data):
                    rtp.data = rtp.data[:-padding_len]
            if ssrc not in self.streams:
                meta = StreamMetadata(
                    ssrc=ssrc, src_ip=src_ip, dst_ip=dst_ip, dst_port=dport,
                    src_mac=src_mac, dst_mac=dst_mac, protocol="AES67",
                    dscp=dscp, ttl=ttl, vlan_id=vlan_id
                )
                if dst_ip in self.sap_configs:
                    s = self.sap_configs[dst_ip]
                    meta.session_name, meta.channels, meta.sample_rate = s.session_name, s.channels, s.sample_rate
                    meta.encoding, meta.ptime, meta.payload_type = s.encoding, s.ptime, s.payload_type
                    meta.clock_domain, meta.ts_refclk, meta.mediaclk = s.clock_domain, s.ts_refclk, s.mediaclk
                self.streams[ssrc] = AudioStream(metadata=meta)
            
            stream = self.streams[ssrc]
            self._analyze_packet_timing(stream, rtp, ts, rtp_offset, ttl)
        except Exception as e:
            self._record_packet_error("RTP", e)

    def _handle_dante_unicast(self, ts, udp_buf, src_ip, dst_ip, dport, udp_offset, src_mac, dst_mac, dscp, ttl, vlan_id):
        try:
            if len(udp_buf) < 10: return
            
            flow_id = struct.unpack('>H', udp_buf[2:4])[0]
            val_bytes = udp_buf[4:9]
            val = int.from_bytes(val_bytes, byteorder='big')
            
            # Sequence number: derived from 5-byte sample-accurate timestamp
            # Dante low-latency flow typically packages 16 samples per packet
            seq = (val // 16) & 0xFFFF
            rtp_ts = val & 0xFFFFFFFF
            
            # Generate a pseudo-SSRC that is uniquely mapped to the unicast flow
            key_str = f"{dst_ip}:{dport}"
            h = hashlib.md5(key_str.encode()).digest()
            pseudo_ssrc = 0xDA000000 | (struct.unpack('>I', h[:4])[0] & 0x00FFFFFF)
            
            if pseudo_ssrc not in self.streams:
                # Deduce channel count dynamically (standard Dante is L24, 16 samples/packet)
                payload_len = len(udp_buf) - 9
                channels = max(1, payload_len // 3 // 16)
                
                meta = StreamMetadata(
                    ssrc=pseudo_ssrc, src_ip=src_ip, dst_ip=dst_ip, dst_port=dport,
                    src_mac=src_mac, dst_mac=dst_mac, protocol="Dante (Unicast)",
                    session_name=f"Dante Unicast Flow {flow_id}",
                    encoding="L24", sample_rate=48000, channels=channels, ptime=0.333,
                    dscp=dscp, ttl=ttl, vlan_id=vlan_id
                )
                self.streams[pseudo_ssrc] = AudioStream(metadata=meta)
                
            stream = self.streams[pseudo_ssrc]
            
            # Mock RTP class for timing analysis compatibility
            class MockRTP:
                def __init__(self, seq, ts, data):
                    self.seq = seq
                    self.ts = ts
                    self.data = data
                def __len__(self):
                    return len(self.data) + 9
                    
            mock_rtp = MockRTP(seq, rtp_ts, udp_buf[9:])
            self._analyze_packet_timing(stream, mock_rtp, ts, udp_offset, ttl)
        except Exception as e:
            self._record_packet_error("Dante unicast", e)

    # AVTP: consecutive packets behind the sequence high-water mark before we treat it as a forward jump
    # (a burst loss of 128+ packets looks "behind" in 8-bit modular arithmetic)
    AVTP_RESYNC_RUN = 16
    AVTP_OOO_LOG_LIMIT = 10000
    AVTP_ERROR_KINDS_LIMIT = 20  # 記録する例外の種類の上限（メモリを際限なく使わないため）
    AAF_BYTES_PER_SAMPLE = {"INT32": 4, "INT24": 3, "INT16": 2}

    AVB_OBS_LIMIT = 16  # distinct observed values kept per field (more than one distinct value already decides a comparison)

    def _observe(self, obs, key, value):
        values = obs[key]
        if value in values: return
        if len(values) < self.AVB_OBS_LIMIT:
            values.append(value)
        else:
            obs["truncated"] = True

    def _reject_avtp(self, sid, aaf):
        """Count an AAF packet of a known stream that cannot be decoded into it (format change, malformed)."""
        stream = self.streams.get(sid)
        if stream is None: return
        obs = stream.stats["avb_observed"]
        obs["rejected_packets"] += 1
        variant = {"format": aaf.format, "nsr": aaf.nsr, "channels": aaf.channels,
                   "bit_depth": aaf.bit_depth, "stream_data_length": aaf.data_len}
        if variant not in obs["rejected_formats"] and len(obs["rejected_formats"]) < 8:
            obs["rejected_formats"].append(variant)

    def _handle_avtp(self, ts, buf, l2_len, offset):
        """AVTP Audio Format (AAF) PDU of AVB/Milan. Other AVTP subtypes (CRF, etc.) are ignored."""
        try:
            aaf = AvtpParser.parse_aaf(buf[l2_len:])
            if aaf is None:
                # snaplen で切れた AAF は黙って捨てず、理由をストリーム単位で残す
                tsid = AvtpParser.truncated_aaf_stream_id(buf[l2_len:])
                if tsid is not None:
                    known = self.streams.get(tsid)
                    if known is not None:
                        known.stats["avb_observed"]["snaplen_truncated_packets"] += 1
                    else:
                        self.avtp_skipped[tsid] = "payload truncated by the capture (snaplen too small)"
                return

            sid = aaf.stream_id
            known = self.streams.get(sid)
            if known is not None:
                # L2 destination and VLAN are observable even if the payload cannot be decoded
                self._observe(known.stats["avb_observed"], "dst_macs", buf[0:6].hex(':'))
                self._observe(known.stats["avb_observed"], "vlan_ids", AvtpParser.vlan_info(buf)[0])

            encoding = AAF_FORMAT_ENCODING.get(aaf.format)
            sample_rate = AAF_NSR_HZ.get(aaf.nsr)
            if encoding is None or sample_rate is None or aaf.channels == 0:
                if known is None:
                    # Remembered for reporting only: a later valid packet may still start the stream
                    self.avtp_skipped[sid] = f"unsupported AAF format={aaf.format} nsr={aaf.nsr} ch={aaf.channels}"
                else:
                    self._reject_avtp(sid, aaf)
                return

            # Structural validation: whole sample frames only, and a bit depth that fits the container
            bytes_per_sample = self.AAF_BYTES_PER_SAMPLE[encoding]
            frame_bytes = bytes_per_sample * aaf.channels
            if (aaf.data_len == 0 or aaf.data_len % frame_bytes != 0
                    or not 0 < aaf.bit_depth <= bytes_per_sample * 8):
                self._reject_avtp(sid, aaf)
                return
            samples_per_pkt = aaf.data_len // frame_bytes
            fmt_key = (aaf.format, aaf.nsr, aaf.channels, aaf.bit_depth)

            if known is not None:
                # Record what is on the wire before any decode decision, so a cross-check cannot pass on the packets
                # that happened to be accepted. Packet size may only vary by one sample where the packet rate does not
                # divide the sample rate evenly (44.1 kHz: 5/6 samples); otherwise a change cannot be decoded into the
                # same WAV, like a changed format.
                self._observe(known.stats["avb_observed"], "samples_per_frame", samples_per_pkt)
                st0 = self._avtp_state[sid]
                tolerance = 1 if sample_rate % 8000 else 0
                if fmt_key != st0["fmt_key"] or abs(samples_per_pkt - st0["samples_per_pkt"]) > tolerance:
                    self._reject_avtp(sid, aaf)
                    return

            if known is None:
                self.avtp_skipped.pop(sid, None)
                vlan_id, pcp = AvtpParser.vlan_info(buf)
                meta = StreamMetadata(
                    ssrc=sid, src_ip=buf[6:12].hex(':'), dst_ip=buf[0:6].hex(':'), dst_port=0,
                    src_mac=buf[6:12].hex(':'), dst_mac=buf[0:6].hex(':'), protocol="AVB (AAF)",
                    encoding=encoding, sample_rate=sample_rate, channels=aaf.channels,
                    ptime=samples_per_pkt / sample_rate * 1000.0, payload_type=0,
                    vlan_id=vlan_id, pcp=pcp, bit_depth=aaf.bit_depth,
                    samples_per_frame=samples_per_pkt
                )
                self.streams[sid] = AudioStream(metadata=meta)
                # last_seq/ext_seq: sequence high-water mark (8-bit raw / unwrapped)
                # cum_next: samples carried by all packets before the next one (media time is counted in samples)
                # ref_ns/ref_cum: last packet that carried a valid avtp_timestamp (unwrapped ns / its sample count)
                self._avtp_state[sid] = {
                    "fmt_key": fmt_key, "samples_per_pkt": samples_per_pkt, "late_run": 0,
                    "late_buf": [], "late_logged": 0,
                    "last_seq": aaf.seq, "ext_seq": aaf.seq, "cum_next": 0,
                    "ref_ns": aaf.avtp_timestamp if aaf.timestamp_valid else 0, "ref_cum": 0,
                    "phase": 0 if aaf.timestamp_valid else None,
                }
                # Every value seen on the wire, so later cross-checks cannot pass on the first packet alone
                self.streams[sid].stats["avb_observed"] = {
                    "dst_macs": [buf[0:6].hex(':')], "vlan_ids": [vlan_id], "samples_per_frame": [samples_per_pkt],
                    "rejected_packets": 0, "rejected_formats": [], "truncated": False,
                    "snaplen_truncated_packets": 0}
                ext_seq = aaf.seq
                cum_at = 0
            else:
                st = self._avtp_state[sid]
                d = (aaf.seq - st["last_seq"]) & 0xFF
                # 再同期の直後は、保留から戻した先頭パケットを「前方への大きな飛び」として受け入れる
                force_forward = st.pop("force_forward", False)
                # 欠落が 240 個以上だと、再同期を待つ 16 個の途中で連番が一周して「順番どおり」に見えてしまう。
                # 8bit の連番だけでは区別できないため、そこは少なく数える（マニュアルの制限事項に記載）。
                if d >= 128 and not force_forward:
                    # Behind the high-water mark: late or duplicated packet. The WAV builder cannot reorder, so drop it.
                    st["late_run"] += 1
                    if st["late_run"] < self.AVTP_RESYNC_RUN:
                        # 本当は大量欠落の後の正常パケットかもしれないので、再同期に備えて保留しておく
                        st["late_buf"].append((ts, buf, l2_len, offset))
                        log = self.streams[sid].error_log
                        if len(log) < self.AVTP_OOO_LOG_LIMIT:
                            log.append({"ts": ts, "type": "OOO", "seq": aaf.seq, "count": 0})
                            st["late_logged"] += 1
                        return
                    # Persistently "behind" means it was really a long forward jump (burst loss): resynchronize.
                    # 保留したパケットは遅着ではなかったので、OOO 記録を取り消して到着順に処理し直す。
                    # こうしないと正常な 15 パケットが無音になり、欠落数もその分多く数えられる。
                    replay = st["late_buf"]
                    log = self.streams[sid].error_log
                    for _ in range(st["late_logged"]):
                        log.pop()
                    st.update(late_run=0, late_buf=[], late_logged=0, force_forward=True)
                    for pending in replay:
                        self._handle_avtp(*pending)
                    self._handle_avtp(ts, buf, l2_len, offset)
                    return
                if d == 0:
                    return  # duplicate of the newest packet: must not move the timestamp reference
                # 順番どおりのパケットが来たので、保留していたものは本当の遅着だった
                st.update(late_run=0, late_buf=[], late_logged=0)
                ext_seq = st["ext_seq"] + d
                # Lost packets are assumed to have carried the stream's first packet size
                cum_at = st["cum_next"] + (d - 1) * st["samples_per_pkt"]
                st.update(last_seq=aaf.seq, ext_seq=ext_seq)

            st = self._avtp_state[sid]
            stream = self.streams[sid]
            # Predict this packet's media time from the last valid timestamp and the samples carried since, then
            # resolve the 32-bit ns wrap (~4.29 s) toward the prediction. This stays correct across packet loss,
            # for varying packet sizes, and for sparse streams where avtp_timestamp is only valid (tv=1) on some packets.
            pred_ns = st["ref_ns"] + round((cum_at - st["ref_cum"]) * 1e9 / sample_rate)
            if aaf.timestamp_valid:
                if st["phase"] is None:
                    # First valid timestamp after tv=0 packets: align the timestamp clock to our relative media
                    # clock here, so the jump between the two epochs is not mistaken for jitter.
                    st["phase"] = aaf.avtp_timestamp - pred_ns
                delta = ((aaf.avtp_timestamp - st["phase"] - pred_ns) + 0x80000000) % 0x100000000 - 0x80000000
                ext_ns = pred_ns + delta
                st.update(ref_ns=ext_ns, ref_cum=cum_at)
            else:
                ext_ns = pred_ns
            st["cum_next"] = cum_at + samples_per_pkt
            # Convert ns to sample ticks so the RTP jitter formula (ticks / sample_rate) is reused
            media_ts = round(ext_ns * sample_rate / 1e9)

            self._analyze_packet_timing(stream, _AvtpPdu(ext_seq, media_ts, aaf.payload), ts, offset + l2_len, None)
        except Exception as e:
            # 1パケットの異常で解析全体は止めないが、握りつぶさず種類ごとに件数を残して画面とレポートに出す
            key = f"{type(e).__name__}: {e}"[:200]
            if key in self.avtp_errors or len(self.avtp_errors) < self.AVTP_ERROR_KINDS_LIMIT:
                self.avtp_errors[key] = self.avtp_errors.get(key, 0) + 1

    def _analyze_packet_timing(self, stream, rtp, ts, rtp_offset, ttl):
        # Discard duplicate packets (e.g. from VLAN mirroring), ignore if same sequence
        if stream.packets and stream.packets[-1].seq == rtp.seq:
            return

        arrival_diff = 0.0
        jitter = 0.0
        if stream.packets:
            last = stream.packets[-1]
            arrival_diff = ts - last.pcap_ts
            sr = stream.metadata.sample_rate if stream.metadata.sample_rate else 48000
            expected_diff = (rtp.ts - last.rtp_ts) / sr
            d = abs(arrival_diff - expected_diff)
            # RFC 3550 Section 6.4.1: interarrival jitter estimator J(i) = J(i-1) + (|D(i-1,i)| - J(i-1)) / 16
            jitter = last.jitter + (d - last.jitter) / 16.0
        
        # Sequence analysis
        if stream.packets:
            last_seq = stream.packets[-1].seq
            diff = (rtp.seq - last_seq) & 0xFFFF
            if 1 < diff < 3000:
                stream.error_log.append({
                    "ts": ts, "type": "LOSS", "seq_missing": (last_seq + 1) & 0xFFFF, 
                    "count": diff - 1, "index": len(stream.packets)
                })

        header_len = len(rtp) - len(rtp.data)
        pkt_info = PacketInfo(
            seq=rtp.seq, rtp_ts=rtp.ts, pcap_ts=ts, 
            payload_offset=rtp_offset + header_len,
            payload_len=len(rtp.data),
            jitter=jitter, arrival_diff=arrival_diff
        )
        stream.packets.append(pkt_info)
        stream.stats["max_jitter"] = max(stream.stats["max_jitter"], jitter)
        if ttl is not None:  # L2 (AVB) streams have no TTL
            stream.stats["min_ttl"] = min(stream.stats["min_ttl"], ttl)
            stream.stats["max_ttl"] = max(stream.stats["max_ttl"], ttl)

    def load_payloads(self, ssrc: int) -> List[Tuple[int, bytes]]:
        """For WAV export (batch load)"""
        if ssrc not in self.streams: return []
        res = []
        try:
            with open(self.pcap_path, 'rb') as f:
                for p in self.streams[ssrc].packets:
                    f.seek(p.payload_offset)
                    res.append((p.seq, f.read(p.payload_len)))
        except OSError: pass
        return res

    def iter_payloads(self, ssrc: int):
        """Generator for analysis (memory-safe streaming load)"""
        if ssrc not in self.streams: return
        try:
            with open(self.pcap_path, 'rb') as f:
                for p in self.streams[ssrc].packets:
                    f.seek(p.payload_offset)
                    yield p.seq, p.pcap_ts, f.read(p.payload_len)
        except OSError: pass
