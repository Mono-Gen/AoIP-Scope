import io
import wave
import numpy as np
from typing import List, Tuple

class AudioEngine:
    @staticmethod
    def decode_rtp(payload: bytes, num_channels: int, encoding: str = "L24") -> np.ndarray:
        """
        [Section 5-2 Extension] Decode L24 (24-bit) or L16 (16-bit) Big-Endian
        """
        if not payload:
            return np.zeros((num_channels, 0), dtype=np.int32)

        # AVTP AAF (IEEE 1722) uses the same big-endian packing as RTP L24/L16
        if encoding == "INT24":
            encoding = "L24"
        elif encoding == "INT16":
            encoding = "L16"

        if encoding == "INT32":
            # 32-bit Big-Endian -> int32 (24-bit audio is left-justified, kept as-is here)
            usable = (len(payload) // 4) * 4
            samples_int32 = np.frombuffer(payload[:usable], dtype='>i4').astype(np.int32)
            n_frames = len(samples_int32) // num_channels
            return samples_int32[:n_frames * num_channels].reshape(n_frames, num_channels).T

        if encoding == "L24":
            raw = np.frombuffer(payload, dtype=np.uint8)
            valid_len = (len(raw) // 3) * 3
            raw = raw[:valid_len]
            num_samples_total = valid_len // 3
            if num_samples_total == 0: return np.zeros((num_channels, 0), dtype=np.int32)
            
            # Big-Endian 24bit -> int32: Place MSB in byte[0], interpret as big-endian int32, and sign-extend via 8-bit right shift
            padded = np.zeros((num_samples_total, 4), dtype=np.uint8)
            padded[:, 0] = raw[0::3]  # MSB
            padded[:, 1] = raw[1::3]  # Mid
            padded[:, 2] = raw[2::3]  # LSB
            # padded[:, 3] = 0  (already zero)
            
            samples_int32 = padded.view(np.dtype('>i4')).reshape(-1).astype(np.int32)
            samples_int32 = samples_int32 >> 8  # Sign extension: Shift the 32-bit value 8 bits right to fit within the 24-bit range
            
            n_frames = num_samples_total // num_channels
            return samples_int32[:n_frames * num_channels].reshape(n_frames, num_channels).T
            
        elif encoding == "L16":
            # 16-bit Big-Endian -> int16
            samples_int16 = np.frombuffer(payload, dtype='>i2').astype(np.int32)
            num_samples_total = len(samples_int16)
            n_frames = num_samples_total // num_channels
            return samples_int16[:n_frames * num_channels].reshape(n_frames, num_channels).T
            
        else:
            raise ValueError(f"Unsupported encoding: {encoding}")

    @staticmethod
    def generate_wav_with_timing(packet_data: List[Tuple[int, bytes]], num_channels: int, sample_rate: int, encoding: str = "L24", ptime: float = 1.0, solo_ch: int = None, ch_list: List[int] = None) -> bytes:
        """
        [Section 5-3 Compliant] Output WAV with timing correction and bit depth maintained
        """
        if not packet_data: return b""
        
        # NOTE: packet_data should already be in chronological order from PcapAnalyzer.
        # DO NOT sort by seq alone as it wraps around every 65536 packets.
        
        expected_samples_per_packet = round(sample_rate * (ptime / 1000.0))
        all_samples = []
        last_seq = packet_data[0][0] - 1

        for seq, payload in packet_data:
            gap = (seq - last_seq - 1) & 0xFFFF
            if 0 < gap < 1000:
                all_samples.append(np.zeros((num_channels, expected_samples_per_packet * gap), dtype=np.int32))
            
            samples = AudioEngine.decode_rtp(payload, num_channels, encoding)
            if samples.size > 0:
                all_samples.append(samples)
            last_seq = seq

        if not all_samples: return b""
        full_pcm = np.concatenate(all_samples, axis=1)

        if ch_list is not None:
            # Slicing multiple channels (e.g. [2, 3] for 3,4ch stereo)
            valid_ch = [c for c in ch_list if 0 <= c < full_pcm.shape[0]]
            if valid_ch:
                full_pcm = full_pcm[valid_ch, :]
                out_channels = len(valid_ch)
            else:
                out_channels = num_channels
        elif solo_ch is not None:
            idx = int(solo_ch)
            if 0 <= idx < full_pcm.shape[0]:
                full_pcm = full_pcm[idx : idx + 1, :]
            out_channels = 1
        else:
            out_channels = num_channels

        # Maintain output bit depth
        if encoding == "INT32":
            # AAF INT32 often carries 24-bit audio left-justified (low 8 bits zero): store it losslessly as 24-bit.
            if not np.any(full_pcm & 0xFF):
                full_pcm = full_pcm >> 8
                sampwidth = 3
            else:
                sampwidth = 4
        elif encoding in ("L24", "INT24"):
            sampwidth = 3
        else:
            sampwidth = 2

        with io.BytesIO() as wav_io:
            with wave.open(wav_io, 'wb') as ww:
                ww.setnchannels(out_channels)
                ww.setsampwidth(sampwidth)
                ww.setframerate(sample_rate)

                if sampwidth == 3:
                    clipped = np.clip(full_pcm, -8388608, 8388607).astype('<i4')
                    # Little-endian int32 -> keep the low 3 bytes of each sample (two's complement)
                    packed = clipped.T.reshape(-1).view(np.uint8).reshape(-1, 4)[:, :3]
                    ww.writeframes(packed.tobytes())
                elif sampwidth == 4:
                    ww.writeframes(full_pcm.astype('<i4').T.flatten().tobytes())
                else:
                    clipped = np.clip(full_pcm, -32768, 32767).astype('<i2')
                    ww.writeframes(clipped.T.flatten().tobytes())

            return wav_io.getvalue()

    @staticmethod
    def get_waveform_data_all_channels(packet_data: List[Tuple[int, bytes]], num_channels: int, sample_rate: int, encoding: str = "L24", ptime: float = 1.0, start_ts: float = 0, num_points: int = 2000):
        wav_binary = AudioEngine.generate_wav_with_timing(packet_data, num_channels, sample_rate, encoding, ptime)
        if not wav_binary: return {"channels": []}
        
        with io.BytesIO(wav_binary) as bio:
            with wave.open(bio, 'rb') as wr:
                n_frames = wr.getnframes()
                sampwidth = wr.getsampwidth()
                raw_bytes = wr.readframes(n_frames)
                
                if sampwidth == 3:
                    num_samples = len(raw_bytes) // 3
                    padded = np.zeros((num_samples, 4), dtype=np.uint8)
                    # WAV L24 is little-endian (LSB, Mid, MSB) -> Place in int32 byte[0:3]
                    padded[:, 0:3] = np.frombuffer(raw_bytes, dtype=np.uint8).reshape(-1, 3)
                    pcm_data = padded.view(np.dtype('<i4')).reshape(n_frames, wr.getnchannels()).T
                    max_val = 8388608.0
                elif sampwidth == 4:
                    pcm_data = np.frombuffer(raw_bytes, dtype='<i4').reshape(n_frames, wr.getnchannels()).T
                    max_val = 2147483648.0
                else:
                    pcm_data = np.frombuffer(raw_bytes, dtype=np.int16).reshape(n_frames, wr.getnchannels()).T
                    max_val = 32768.0
        
        total_frames = pcm_data.shape[1]
        step = max(1, total_frames // num_points)
        channels_data = []
        for ch in range(pcm_data.shape[0]):
            ch_pcm = pcm_data[ch]
            mins, maxs = [], []
            for i in range(0, total_frames, step):
                chunk = ch_pcm[i : i + step]
                if len(chunk) > 0:
                    mins.append(float(np.min(chunk)) / max_val)
                    maxs.append(float(np.max(chunk)) / max_val)
            channels_data.append({"min": mins, "max": maxs})

        return {
            "channels": channels_data,
            "total_samples": total_frames,
            "duration": total_frames / sample_rate,
            "start_ts": start_ts
        }
