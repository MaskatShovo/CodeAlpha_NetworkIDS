# Verification record

Date: December 1, 2026 (Asia/Dhaka).
Environment: Windows 11 Home 64-bit, Python 3.13.0, Scapy 2.8.0.

## Initial setup history (before Npcap installation)

- Downloaded Suricata 8.0.8 Windows MSI from OISF's official download link. Windows Authenticode verification returned Valid, signer Open Information Security Foundation Inc.
- Extracted the MSI into the local workspace without a system-wide install.
- Engine `-V` did not start: Windows status 0xC0000135 (runtime dependency missing).
- Wrapper configuration check likewise failed before the engine could validate YAML/rules. Do not interpret this as a successful configuration check.
- Generated a 13-packet synthetic positive fixture and a separate one-packet benign fixture. No packets transmitted by these generation commands.
- `python -W error::ResourceWarning -m unittest discover -s tests -v`: 4 tests passed, covering fixture composition, negative-control content, response recording, refusal to overwrite incident output and visible malformed-input errors.

## Initial pending checklist (current outcomes below)

- Complete Npcap's interactive administrator installation and retry engine startup.
- Resolve any remaining runtime dependency, then validate the configuration and all rules.
- Run both PCAPs through Suricata and record observed signatures/counts.
- Verify benign control does not alert under the local rules.
- Run live loopback monitoring and send the harmless localhost marker.
- Record incidents from actual EVE output and document human triage.
- Verify fresh-checkout setup, screenshots and demo.

The initial failures above are historical. Current engine and live results follow.

## Current verified results

Npcap 1.90 is installed and running. Suricata `-V` returns 8.0.8 with exit 0. Updated the wrapper to locate the packaged classification/reference files and repository threshold file instead of assuming a system installation directory.

| Check | Observed result |
| --- | --- |
| Configuration validation, final configuration | Passed, exit 0 |
| Positive synthetic PCAP, 13 packets | One alert each for 1000001, 1000002, 1000003 |
| Benign synthetic PCAP, 1 packet | Zero alerts |
| Response recorder on positive engine output | Three local incident records |
| Live batch monitor: two localhost markers, separated in time | Two packets, two completed batches, two alerts for 1000001 |
| Live batch monitor: two ordinary localhost messages | Two packets, two completed batches, zero alerts |
| Response recorder on live positive EVE output | Two local incident records |
| Fixture/response tests | Four passed |
| Fresh source copy and clean Python environment | Dependency install, four tests, fixture generation and real engine replay passed |

Machine-readable excerpts of actual EVE alerts and run summaries are in `evidence/results.json`. Original PCAPs and full logs remain local under ignored `output/` paths. Positive live run: `output/live-batch-06`; benign live run: `output/live-benign-01`.

The live monitor captures with Scapy/Npcap and feeds closed batches into Suricata's continuous PCAP-directory mode. Suricata remains responsible for detection. Direct native PCAP capture crashed with 0xC0000005 using both minimal and packaged configuration; its root cause is not established. Do not describe direct native capture as verified.

The monitor preserves archived PCAP originals, publishes queue copies atomically, and waits for Suricata to remove each processed queue copy. Engine stats counters did not provide a reliable cumulative drain check across files in this run, so completion is tracked by processed queue copies instead. Queue overflow and drain timeout are explicit failures.

Windows console-break shutdown returns 0xC000013A, without a graceful engine summary. Alerts were observed and all queued copies processed before shutdown. Longer running sessions, load behavior and manual Ctrl+C during monitoring remain unverified.

## Remaining before submission

- Record screenshots and a demonstration of positive/negative detection and incident triage.
- Perform manual Ctrl+C checks and review longer-running behavior if included in the demo.
- Finish final repository review and publishing under the submitting user's account.
