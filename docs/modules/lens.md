# LENS

Firmware static analysis and camera-assisted evidence workflows.

## What it does

- Performs static analysis of firmware images: format detection, header
  structure inspection, and bounded printable-string extraction.
- Retains an operator-selected firmware image and records its SHA-256 digest,
  analysis metadata, and source provenance as evidence without retaining the
  operator's full local path.
- Camera hardware is capability-gated — desktop builds never claim it.

## Primary action (press `5`)

1. If `<data-root>/lens/firmware.bin` exists, copies that file into a unique
   evidence directory, analyzes the retained copy, and commits the evidence
   record and analysis event together. Input is limited to 64 MiB. The file
   is read as data and is never executed.
2. If no local firmware file is selected, registers the bundled synthetic
   image and analyzes the bundled synthetic firmware fixture. Both are labeled
   as fixtures; neither represents a camera capture.

LENS runs on a worker. Press `5` while it is working to request cancellation.
Cancellation is checked while copying and before the evidence record commits;
an interrupted acquisition may leave an unregistered partial file in the
acquisitions directory for inspection.

## Firmware analysis reference

| Step | Detail |
| --- | --- |
| Format detection | Recognizes ELF, U-Boot uImage, UBI, SquashFS headers by magic bytes |
| Window | Analyzes the first 1 MiB; the entire retained file is hashed |
| Strings | Up to 16 printable strings, 4–80 characters each, from the window |
| Output | Format label plus extracted strings, registered as evidence |

## Rows shown on the page

LENS-registered evidence items and events — kind, title, digest, source.

## Limitations

- Static analysis is signature/string level only: no disassembly, decompression,
  or filesystem extraction.
- Camera capture is not wired in current builds; visual imagery is fixture
  data labeled as simulated. The cached device SDK currently contains
  libcamera 0.7, below the project's 0.8 camera integration contract.
- Unvalidated on physical hardware.
