# PACKET

Packet capture analysis — offline PCAP parsing plus a bounded live capture
backend on Linux.

## What it does

- Parses classic PCAP files (Ethernet link type) and extracts per-packet
  records, endpoints, conversations, DNS query names, and TLS client-hello
  server names.
- On Linux with sufficient privilege, captures live traffic with an
  `AF_PACKET` raw socket into a bounded PCAP evidence file.
- Persists analysis events so PACKET history survives restarts.
- Streams local PCAP analysis and evidence retention one frame at a time, so
  importing a 64 MiB capture does not require a same-sized RAM allocation.

## Primary action (press `5`)

1. If `<data-root>/packet/live-interface.txt` exists, its single interface name
   selects live capture. Press `5` once to review the selection and again within
   30 seconds to confirm you are authorized to capture on that interface.
2. Otherwise, if `<data-root>/packet/import.pcap` exists, it is copied through
   the confined file reader into private evidence storage and the retained copy
   is analyzed. If neither file exists, the synthetic fixture is analyzed.
3. Live capture and local import are retained under `exports/captures/` and
   registered as hashed evidence before the analysis is reported. Failure to
   capture, retain, or register evidence is reported; it does not silently
   fall back to a fixture.

The packet action runs on a worker. While it is running, press `5` on the
PACKET page to request cancellation. Cancellation is checked during live
capture, confined import copying, evidence hashing, and file analysis. Once
evidence registration begins, the operation may finish. A cancellation after
copying can leave an unregistered retained file for operator reconciliation.
Leaving the page clears an unconfirmed live-capture request.

## Rows shown on the page

Per-packet detail rows from the most recent capture: packet number, protocol
(TCP/UDP/IPv4/IPv6), source/destination with ports, DNS and TLS markers,
endpoint and conversation counts. Rows use the most recent recorded PACKET
analysis and identify the currently selected next input.

## Analyzer reference

PCAP input is limited to 64 MiB and 250,000 records per analysis. These bounds
cap memory and CPU use on the device; larger inputs fail with an explicit
limit error instead of returning a partial result.

| Extracted | Notes |
| --- | --- |
| Endpoints | IP addresses seen, with packet counts; capped at 2048 distinct |
| Conversations | Ordered endpoint+port pairs with protocol; capped at 2048 |
| Per-packet records | Index, timestamp, captured length, endpoints, ports, protocol, DNS/TLS flags, first-32-byte prefix; capped at 1000 |
| DNS | UDP/TCP port 53 detection plus query-name extraction (compression-pointer safe) |
| TLS | Client-hello SNI extraction |
| Malformed | Truncated/invalid packets counted and surfaced in the summary |

Hard limits (defense against hostile or huge captures): 64 MiB input ceiling,
the 65,535-byte Ethernet frame bound, the table caps above, and the per-packet
record cap — truncation is reported explicitly rather than silently dropped.

## Packet annotations

Capture analysis also produces annotation events recorded in the
`packet_annotations` table (capture id, packet index, note). These are part of
the forensic export.

## Interpreting results

- `N packets, E endpoints, C conversations, DNS D` — headline counts.
- `malformed/truncated M` — packets that could not be fully decoded.
- `endpoint table full (+X)` — more distinct endpoints than the cap; the
  analysis is a truncated view.

## Requirements and limitations

| Feature | Requirement |
| --- | --- |
| Offline pcap analysis | None — works everywhere |
| Live capture | Linux, root or `CAP_NET_RAW` on the process |
| Live capture scope | One explicitly selected Ethernet interface; bounded counts only — not a continuous sniffer |

Live capture on the Cardputer has **not been validated on hardware**.
The defaults are up to 64 packets, at most 1600 captured bytes per packet,
and a three-second window. The PCAP preserves the original frame length when
the captured bytes are truncated.
