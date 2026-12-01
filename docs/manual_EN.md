# AoIP-Scope User Manual (English Version)

AoIP-Scope is a professional Command-Line Interface (CLI) diagnostic tool designed to capture live Audio over IP (AoIP) multicast streams (such as AES67 and ST 2110-30/31) on network interfaces, and perform in-depth analysis of PTP synchronization stability, packet loss, and jitter.

---

## 1. Environment & Prerequisites

To ensure the correct operation of this tool, the following environment is required:

- **Supported OS**: Windows 10 / 11 (64-bit)
- **Capture Driver**: **Npcap** (or WinPcap) installation is mandatory.
  - *Note*: If Npcap is not installed, network interface retrieval (`ifaces`) and live packet capturing (`record`) will not function.
  - Please download and install Npcap from the official website beforehand.
- **Execution Rights**: Capturing network packets in real-time (`record`) requires **Administrator rights**. Please launch your Command Prompt or PowerShell with "Run as Administrator".
  - *Note*: Administrator rights and Npcap are NOT required if you are only performing offline PCAP file analysis (`analyze`).

---

## 2. Installation

1. Extract the provided ZIP file (`AoIP-Scope_v0.12.0.zip`) into any desired directory.
2. The executable file `AoIP-Scope.exe` in the extracted folder is the standalone application.

---

## 3. Basic Usage & Subcommands

When launched without command-line arguments, AoIP-Scope starts in **Interactive Mode (REPL)**. When launched with arguments, it operates in **One-shot Mode**.

### 3.1 Interactive Mode (REPL)
If you run `AoIP-Scope.exe` without any arguments, an interactive shell environment will launch. You can repeatedly enter and run commands at the `aoip-scope > ` prompt, allowing you to perform consecutive PCAP analyses, WAV extractions, or interface listings without the program closing.

**How to Launch:**
```powershell
.\AoIP-Scope.exe
```

**Example Commands within Interactive Mode:**
- `analyze ./raw_capture.pcapng` (Analyze PCAP file)
- `analyze ./raw_capture.pcapng --ssrc 0x4B3D2A1C --out extracted.wav` (Extract audio to WAV)
- `ifaces` (Show network interface list)
- `analyze -h` (Show help for analyze command. It returns to the prompt instead of closing)
- `help` or `?` (Show help for the interactive mode)
- `exit` or `quit` (Exit the interactive mode)

---

### 3.2 One-shot Mode & Primary Subcommands
When launched with arguments, the tool executes the specified command and exits immediately. This is suitable for use in automation scripts.

AoIP-Scope provides three primary subcommands:

1. **`analyze`**: Reads a PCAP/PCAPNG file, performs stream inventory/health diagnostics, analyzes PTP synchronization, and extracts decoded audio.
2. **`record`**: Captures live AoIP packets on a network interface and saves them as a PCAPNG file.
3. **`ifaces`**: Lists all available network interfaces.

---

### 3.1 `analyze` Subcommand
Performs in-depth diagnostics on the captured PCAP/PCAPNG file. Offline analysis and audio decoding do not require Npcap installation or Administrator privileges.
*Note: For backwards compatibility, the `analyze` subcommand name itself can be omitted, and the tool will automatically default to analysis if a file path is provided.*

**Key Arguments:**
- `pcap` : File path to the PCAP/PCAPNG file to be analyzed.
- `--list` : Lists discovered streams and network devices and exits immediately without detailed packet analysis or decoding.
- `--ssrc` : The target stream's SSRC in hexadecimal (e.g., `0x12345678`) for audio extraction and payload analysis. For AVB / Milan streams, specify the 64-bit Stream ID shown in the first column (e.g., `0x0211223344550001`).
- `--ans` : (Optional, AVB / Milan) Path to a Hive `.ans` network-state dump. See "Optional: Hive `.ans` dump" below.
- `--out` : Output WAV filename for the extracted audio.
- `--mono` : The 1-based channel number to extract as a single mono WAV file from a multi-channel stream.
- `--ch` : A comma-separated list of channel numbers to extract as a stereo or multi-channel WAV file (e.g., `--ch 3,4` extracts channels 3 and 4 as a stereo WAV).
- `--report` : Generates a detailed JSON diagnostic report.
  - Bandwidth (Mbps) is counted on a different basis per protocol, shown as `L2` or `L3` next to the value (and as `bandwidth_basis` in the report): `L2` for AVB is the Ethernet frame including the VLAN tag; `L3` for AES67 / Dante is IP/UDP/RTP and up. Preamble, FCS and inter-frame gap are not included in either, so compare Mbps values only between streams of the same basis.
- `--inventory [TXT]` : Writes a plain-text inventory of the capture: file and time range, packet counts by protocol (EtherType, AVTP subtype, IP / UDP use), source devices (MAC, IPv4, mDNS name, which audio stream they send), audio streams, SAP announcements, clock (PTP / gPTP) and decode notes. Without a file name it is saved as `<capture name>_inventory.txt` in the current directory. When only `--inventory` is given, no WAV is extracted.

**Example (Perform full stream analysis and summary display):**
```powershell
.\aoip_scope.exe analyze ./raw_capture.pcapng
```

**Example (Quick list of streams only):**
```powershell
.\aoip_scope.exe analyze ./raw_capture.pcapng --list
```

**Example (Extract audio from a specific SSRC and save to a WAV file):**
```powershell
.\aoip_scope.exe analyze ./raw_capture.pcapng --ssrc 0x4B3D2A1C --out ./extracted_audio.wav
```

**Example (Extract channel 1 only as a mono WAV):**
```powershell
.\AoIP-Scope.exe analyze ./raw_capture.pcapng --ssrc 0x4B3D2A1C --mono 1 --out ./extracted_ch1.wav
```

**Example (Extract channels 3 and 4 as a stereo WAV):**
```powershell
.\AoIP-Scope.exe analyze ./raw_capture.pcapng --ssrc 0x4B3D2A1C --ch 3,4 --out ./stereo_34.wav
```
**Note: You can combine any channels, such as `--ch 3,4,5` for a 3-channel WAV.*

**Example (Generate a detailed JSON diagnostic report):**
```powershell
.\aoip_scope.exe analyze ./raw_capture.pcapng --report
```
*The diagnostic report will be saved automatically in the current directory as `report_YYYYMMDD_HHMMSS.json`.*

**Example (Write an inventory of what the capture contains):**
```powershell
.\aoip_scope.exe analyze ./raw_capture.pcapng --inventory
.\aoip_scope.exe analyze ./raw_capture.pcapng --inventory ./site_survey.txt
```
*The text is UTF-8 and is meant to be pasted into tickets or reports. Times are shown in the local time zone of the PC with its UTC offset. gPTP (IEEE 802.1AS) is shown on its own lines, separate from PTP over UDP (see AVB / Milan below). With `--ans`, device names from the dump are added to matching streams and marked as reported, not measured. Up to 1,000 source MACs are listed individually; the rest are summarized in one line. For captures that are not Ethernet (e.g. raw IP or Linux "any" interface), only the totals are given. If the file is cut short, the counts cover the packets before that point and this is stated under [Notes]. The inventory is never written over the input capture or `.ans` file.*

**AVB / Milan (IEEE 1722 AAF) streams:**
AVB streams run directly on Ethernet (EtherType `0x22F0`), not on IP/UDP/RTP, so they are listed with the protocol `AVB (AAF)`. The format (sample rate, channels, bit depth) is read from the AAF header and is never guessed.
```powershell
.\aoip_scope.exe analyze ./milan_capture.pcapng --ssrc 0x0211223344550001 --out ./aaf.wav
```
- INT32 streams that carry 24-bit audio left-justified (lower 8 bits all zero) are written as 24-bit WAV without loss. Streams with real 32-bit data are written as 32-bit WAV.
- The "QoS" column shows the VLAN priority (PCP): 3 (SR class A) or 2 (SR class B) is compliant; untagged frames or other values are flagged.
- gPTP (IEEE 802.1AS, EtherType `0x88F7`) is analyzed separately from PTP over UDP. It is shown as "gPTP (802.1AS) Status" on screen, as `gptp_analysis` in the report and under [Clock] in the inventory: the grandmaster from Announce messages (identity, priority1 / priority2, clockClass, clockAccuracy, stepsRemoved), grandmaster changes in time order, and for each sender the Sync / Follow_Up interval compared with the interval the sender advertises (logMessageInterval). Health is WARNING when fewer than 90% of Sync intervals are within ±30% of the advertised value (the IEEE 802.1AS-2020 requirement), when no Announce or no Sync is seen, when a two-step Sync has no Follow_Up, when more than one domain is seen (Pdelay messages, which 802.1AS always sends on domain 0, are not counted for this), or when no 0x88F7 frame could be decoded as 802.1AS. In the report, `is_healthy` is `null` when the capture has no gPTP frames. A device that announces itself as grandmaster at boot until a better clock takes over (BMCA) is counted as a grandmaster change. Clock offset and link delay cannot be measured from a capture; Pdelay messages are only counted. Only frames with majorSdoId 1 (802.1AS) are decoded; other PTP over Ethernet and malformed frames are only counted, and the counts are shown. When a capture has gPTP but no PTP over UDP, the "PTP Sync Status" line is not shown.
- Limitations: only AAF PCM (INT32 / INT24 / INT16) is decoded. CRF (clock) and AVDECC/ACMP control traffic, and FLOAT32 / AES3 formats are not analyzed. Because the AVTP sequence number is only 8 bits, a burst loss of 127 packets or more (about 16 ms at 8000 packets/s) first looks like reordering. After 16 consecutive such packets the tool re-synchronizes and decodes the held-back packets, so the loss is counted correctly up to 239 packets; a burst loss of 240 packets or more (about 30 ms) wraps the sequence number within that window: it is under-counted and may even be reported as no loss at all, with the packets right after the gap dropped. Packets cut short by the capture length (snaplen) and packets that could not be decoded are listed under "AVB/AVTP Decode Notes" and in `avtp_diagnostics` of the report. Packets that arrive late (out of order) are dropped, since the WAV is rebuilt in sequence order; they appear as `OOO` entries in the report. Lost packets are filled with silence using the first packet's size, so streams with varying packet sizes (e.g. 44.1 kHz) can drift by up to one sample per lost packet. Capture timestamps taken by a host (not hardware) are not suitable for jitter judgement. For every stream (AVB, AES67 and Dante) with 100 packets or more, the tool checks whether the timestamps arrive in bursts: when at least half of the gaps between packets are shorter than a quarter of the packet interval, the jitter value is marked with `*` and explained under "Capture Notes", the inventory notes and `timestamp_quality` in the report. This is most likely the capturing host batching timestamps, but a sender or switch that releases packets in bursts can look the same, so confirm with a capture that has hardware timestamps. The check is skipped when the measured packet rate does not match the stream's packet interval (for example when an SDP has no `a=ptime`), because the interval cannot be trusted then.

---

### 3.2 `record` Subcommand
Captures packets from a specified network interface in real-time and writes them to a file.
*Note: Running this subcommand requires Npcap installation and Administrator rights.*

**Key Arguments:**
- `-i`, `--interface` : The index (1-based number) or the name of the target NIC.
- `-o`, `--out` : Output filename (default: `capture.pcapng`).
- `-m`, `--mode` : Capture mode. Choose either `mirror` (passive SPAN port monitoring) or `join` (active IGMP multicast membership request) (default: `mirror`).
- `--ip` : The multicast IP address to join in `join` mode (e.g., `239.69.100.1`).
- `-t`, `--duration` : Capture duration in seconds. If omitted, the tool continues capturing until manually stopped with `Ctrl+C`.

**Example (Passive capture from a mirror port for 10 seconds):**
```powershell
.\aoip_scope.exe record -i 1 -o ./raw_capture.pcapng -m mirror -t 10
```

**Example (Active capture by sending an IGMP Join request to a multicast group for 5 seconds):**
```powershell
.\aoip_scope.exe record -i 1 -o ./stream_capture.pcapng -m join --ip 239.69.100.1 -t 5
```

---

### 3.3 `ifaces` Subcommand
Displays the list of available Network Interface Cards (NICs), including their IP addresses and MAC addresses. Use this subcommand to identify the "index" or "name" of the target NIC for the `record` command.
*Note: Running this subcommand requires Npcap installation.*

**Example:**
```powershell
.\AoIP-Scope.exe ifaces
```

---

### 3.4 Windows Portability & Usability Features

This tool features intelligent, built-in aids specifically designed for Windows console environments, enabling smooth, portable operation by operators and audio engineers on site:

1. **Terminal Window Auto-Resize**:
   - When launched on Windows, the tool automatically resizes the console window to **140 columns and 45 lines** in columns. This prevents high-density metrics (like SSRC, IP Addresses, Jitter, Bandwidth, and Format/Channel fields) from getting truncated as `...` by Rich layout, ensuring all diagnostic tables display beautifully in full width.
2. **Instant Window-Close Prevention on Double-Click or Drag-and-Drop**:
   - Usually, command-line utilities immediately close the Command Prompt window upon execution completion when double-clicked or when a file is dragged-and-dropped onto their icons.
   - AoIP-Scope detects direct launches and **only pauses the window when double-clicked or when a single PCAP file is dragged-and-dropped onto its icon** by presenting the following prompt:
     ```text
     ==================================================
     Press [Enter] to exit...
     ```
   - This keeps the Command Prompt window open so you can carefully review the diagnostic table at your own pace before pressing `Enter` to close it.
   - *Note*: This pause is automatically skipped when called via standard scripts or subcommands, preserving seamless workflow automation.

**Optional: Hive `.ans` dump (AVB / Milan):**
```powershell
.\aoip_scope.exe analyze ./milan_capture.pcapng --ans ./network_dump.ans --report
```
> **Important:** the `.ans` file is only *decoded* by this tool. Its contents are a device-reported snapshot taken at an unknown time, **not a measurement of the capture**. They are shown in a separate section and are never used to change measured values or to decode audio (the AAF header already carries everything needed).

- Shown: device names, which stream is connected to which device, and the stream format each device declares.
- Cross-check: destination MAC, VLAN, sample rate, encoding, bit depth, channel count and samples per packet are compared **per field** (`MATCH` / `MISMATCH` / `NOT_COMPARABLE`). Every value seen in the capture is compared, not just the first packet. `MATCH` only means that field agrees; it is not a statement about stream health.
- If the same Stream ID carries packets with a different format or malformed headers, those packets are not decoded into the WAV, they are counted in the report (`format.observed.rejected_packets`), and the five format fields become `NOT_COMPARABLE` instead of matching on the first packets only.
- A stream that only one side knows about is **never** a `MISMATCH`: other links, the second network of a redundant pair, a stream that was not running, or non-audio streams such as CRF are listed as "reported but not analyzed here".
- Device counters (e.g. sequence mismatches, late timestamps) are listed only when non-zero, as cumulative values up to the time of the dump; when they occurred and whether they relate to this capture is unknown.
- Dumps whose version is not supported are shown without any comparison. An unreadable file does not stop the analysis; the failure is recorded in the report (`device_reported_snapshot.error`).
- The JSON report gains two sections only when `--ans` is given: `device_reported_snapshot` and `cross_check`. Serial numbers are not copied into the report. The file may contain device identifiers: do not publish it.
- Not supported: channel names (they need the dump's localized strings), and dumps from tools other than Hive.

---

## 4. Troubleshooting

### 4.1 Capture fails to start, or the network interface list is empty
- **Cause 1**: `Npcap` is not installed.
  - *Solution*: Install Npcap. It is recommended to check "Support raw 802.11 traffic (and monitor mode) for wireless adapters" or ensure WinPcap API compatibility is enabled during installation.
- **Cause 2**: The command line was not launched with Administrator privileges.
  - *Solution*: Re-launch your Command Prompt or PowerShell with "Run as Administrator".

### 4.2 Analysis results show "No active RTP streams found"
- **Cause 0**: The capture contains only AVB / Milan traffic of an unsupported kind (e.g., CRF clock streams or FLOAT32 audio). Only AAF PCM audio streams are listed.
- **Cause 1**: There is no actual AoIP audio traffic flowing on the captured network interface.
  - *Solution*: Verify that the correct NIC index was specified via `ifaces`. Also, ensure that Port Mirroring (SPAN) is configured correctly on the network switch.
- **Cause 2**: The network environment requires active multicast stream request.
  - *Solution*: Run the `record` command using `-m join` mode and specify the exact multicast IP address (`--ip`) of the audio stream you want to receive.

### 4.3 Audio extraction fails or outputs "SKIP: Not a raw PCM stream"
- **Cause**: The stream's audio format is not L24 or L16 PCM, or it does not use a valid dynamic RTP payload type (96–127).
  - *Solution*: Check the "Format" column in the analysis summary to confirm that the stream is an AES67 / Dante compliant 24-bit PCM (L24) or 16-bit PCM (L16) stream.

---

## 5. WAV File Size Calculations and Examples (Advanced Reference)

The size of the WAV audio files extracted by this tool is mathematically bound to AoIP-specific protocol parameters (packet transmission interval: `ptime`) and the capture duration (total packet count).

The WAV file size (in bytes) is uniquely determined by the following formula:

$$\text{File Size} = (\text{Total Frames} \times \text{Channels} \times \text{Bytes per Sample}) + 44 \text{ Bytes (WAV Header)}$$
* *Note: `Bytes per Sample` is 3 bytes for 24-bit PCM (L24) and 2 bytes for 16-bit PCM (L16).*
* *Note: `Total Frames` is calculated as $\text{Packet Count} \times \text{Samples per Packet}$.*

Below are real-world examples and breakdowns of two streams extracted from the exact same PCAPNG file.

### Example 1: Dante Multicast (AES67) Stream
* **Filename**: `extract_02CCFD32.wav`
* **Stream Parameters**: 2ch Stereo / L24 (24-bit PCM) / 48000 Hz
* **Transmission Interval (ptime)**: **1.0 ms** (**48 samples** per packet)
* **Total Captured Packets**: 40,137 packets
* **Total Frames Calculation**:
  $$40,137\text{ packets} \times 48\text{ samples} = 1,926,576\text{ frames}$$
* **Duration (seconds)**:
  $$1,926,576 \div 48,000\text{Hz} = \mathbf{40.137\text{ seconds}}$$
* **WAV File Size Calculation**:
  $$1,926,576 \times 2\text{ch} \times 3\text{bytes} + 44\text{bytes} = \mathbf{11,559,500\text{ bytes}}$$

### Example 2: Dante Unicast Stream
* **Filename**: `extract_DA434761.wav`
* **Stream Parameters**: 2ch Stereo / L24 (24-bit PCM) / 48000 Hz
* **Transmission Interval (ptime)**: **0.333 ms** (**16 samples** per packet)
* **Total Captured Packets**: 111,945 packets
* **Total Frames Calculation**:
  $$111,945\text{ packets} \times 16\text{ samples} = 1,791,120\text{ frames}$$
* **Duration (seconds)**:
  $$1,791,120 \div 48,000\text{Hz} = \mathbf{37.315\text{ seconds}}$$
* **WAV File Size Calculation**:
  $$1,791,120 \times 2\text{ch} \times 3\text{bytes} + 44\text{bytes} = \mathbf{10,746,764\text{ bytes}}$$

### Takeaways & Key Concepts
1. **Influence of Packet Transmission Interval (ptime)**:
   A Dante Unicast flow (0.333ms) transmits packets approximately 3 times more frequently than a multicast flow (1.0ms). While the packet count is drastically higher, the payload size (samples per packet) is exactly one-third.
2. **Difference in Captured Duration**:
   Due to slight capture start/stop timing offsets, the unicast flow recorded duration (37.315s) is about 2.8 seconds shorter than the multicast flow (40.137s). This duration offset translates directly to a difference of roughly 812 KB in file size.

Because AoIP-Scope performs bit-perfect data reconstruction directly from network raw payloads, the file sizes precisely reflect the underlying protocol characteristics and capture time windows.

