# DECEPTION

Bounded honeypot listeners run by `spectre-daemon` on behalf of the
application, with every probe recorded to the investigation timeline.

## What it does

- Starts one or more TCP listeners (the bundled deployment uses port 47080)
  that answer any connection with fixed, protocol-aware response strings.
- Records each connection as a `deception.probe` event: source address and
  port, plus a protocol and HTTP-method classification. Request targets,
  headers, and payload bytes are not retained.
- Requires the daemon — the app itself never listens.

## Primary action (press `5`)

1. Connects to the daemon control channel (`AUTH <token>` handshake) and reads
   `STATUS`.
2. Press `5` to start the listener on port 47080 when it is stopped, or stop it
   when it is active.
3. The module rows show listener state and any recorded listener or telemetry
   write errors reported by the daemon.

## Daemon-side behavior

- The listener binds `0.0.0.0` by default (a loopback-only decoy can never be
  probed); use `spectre-daemon --deception-host <addr>` to narrow the bind.
- Probe data is reduced to a fixed protocol/method label before persistence;
  credentials and other request content are never stored.
- Responses are fixed strings only; no attacker-supplied content is ever
  reflected back.

## Rows shown on the page

`deception.listener.connection` events — peer address and protocol/method
classification. Daemon `STATUS` reports the listener address and port, along
with the latest listener error and telemetry write failures.

## Interpreting results

- `"deception":true` in daemon status — listener is active at the reported
  address and port.
- Each probe row is evidence of a connection attempt; the classification can
  distinguish HTTP methods, SSH banners, and unclassified probes.

## Requirements and limits

| Feature | Requirement |
| --- | --- |
| Listener | `spectre-daemon` running with a control token the app can read |
| Probe capture | TCP only; metadata-only classification; connections answered then closed |
| Scope | Not a tarpit or IDS — fixed replies, no protocol emulation beyond the canned response |

See `docs/daemon.md` for daemon operation and the control protocol.
