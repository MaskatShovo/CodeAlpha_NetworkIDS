# Network Intrusion Detection System

Status: configuration, offline detection, continuous live batch-feed monitoring and local incident recording verified. Screenshots, demo recording and final review remain.

## Engine and environment

This lab uses Suricata 8.0.8 for real detection. Use the [official Windows download](https://suricata.io/download/) and install [Npcap](https://npcap.com/#download) for capture. The local development copy was extracted from the signed OISF MSI without a system-wide install. Npcap 1.90 is now installed, and engine startup works. WSL and Docker are not needed for this approach.

Python captures live packets, generates synthetic test inputs and records responses; Suricata performs detection. Direct Suricata live PCAP startup crashed with status 0xC0000005 on this Windows machine, even with the packaged configuration. The verified workaround uses Scapy to publish closed PCAP batches into Suricata's continuous directory watcher.

## Python setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Commands below assume this repository is the working directory. Replace the engine path with your actual location:

```powershell
$engine = 'C:\Program Files\Suricata\suricata.exe'
.\.venv\Scripts\python.exe run_lab.py --engine $engine --check --log-dir output/check-01
.\.venv\Scripts\python.exe generate_traffic.py --output output/scenarios.pcap
.\.venv\Scripts\python.exe generate_traffic.py --output output/benign.pcap --benign
.\.venv\Scripts\python.exe run_lab.py --engine $engine --read output/scenarios.pcap --log-dir output/scenarios-01
.\.venv\Scripts\python.exe run_lab.py --engine $engine --read output/benign.pcap --log-dir output/benign-01
.\.venv\Scripts\python.exe respond.py output/scenarios-01/eve.json output/incidents-01.jsonl
```

Each run requires a new log directory to avoid mixing evidence. The generator refuses to overwrite files. `--check` must succeed before replay/live runs. The wrapper uses Suricata's documented `-T`, `-r`, `-S`, `-l` and PCAP options; see [command-line reference](https://docs.suricata.io/en/suricata-8.0.8/command-line-options.html).

## Verified outcomes

The positive PCAP contains 13 synthetic packets using documentation addresses: one harmless UDP marker, six ICMP echo requests and six TCP SYN packets. Suricata produced one alert each for IDs 1000001, 1000002 and 1000003. The one-packet benign control produced zero alerts. The response script recorded three incidents from actual engine output.

The rules are deliberately small lab examples, not comprehensive intrusion coverage. Repeated ICMP and SYN traffic can be legitimate. The SYN rule counts packets, not distinct ports; its alert does not prove a scan or compromise.

## Live loopback demonstration

Identify the Npcap loopback device (normally `\Device\NPF_Loopback`) and start the verified batch-feed monitor:

```powershell
.\.venv\Scripts\python.exe monitor.py --engine $engine --interface '\Device\NPF_Loopback' --duration 30 --log-dir output/live-01
```

Wait for `Live batch monitor ready.`, then in a second terminal run `python generate_traffic.py --send-local-marker`. This sends one harmless UDP datagram to 127.0.0.1:9999 only. Send it again a few seconds later to demonstrate ongoing monitoring. The monitor stops after the chosen duration and waits for queued batches to be processed. Inspect `output/live-01/eve.json` and run `python respond.py output/live-01/eve.json output/live-01/incidents.jsonl`. Capture permissions depend on Npcap options.

The live verification captured two markers in two separate batches, produced two alerts and recorded two incidents. A second live run captured two ordinary messages in two batches and produced zero alerts.

By default, a BPF filter restricts capture to UDP localhost port 9999. Batches contain at most 128 packets and normally flush each second. The capture queue is bounded at 1024 packets; overflow is reported as failure. Closed batches are archived in `staging/`, and queued copies are atomically published into `incoming/`. Suricata deletes each queued copy after processing; archived originals remain. Directory polling/delay add latency. See [Suricata PCAP live-feed documentation](https://docs.suricata.io/en/suricata-8.0.1/capture-hardware/pcap-file.html).

Windows engine shutdown currently returns console-break status 0xC000013A rather than a graceful engine summary. The monitor records this status and waits for all queued copies to complete before stopping the process. This is a small lab workflow, not a production service: long-duration capture, throughput, broader network rules and shutdown portability have not been validated. `run_lab.py --interface` remains available for diagnosis but is not the verified Windows workflow.

`respond.py` converts alerts into local incident records requiring human triage. It does not block addresses, send notifications or modify the network. Malformed input fails visibly; any partial output must be reviewed. Correlate timestamps/endpoints with the known lab action, document disposition, and preserve evidence.

## Verification

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Four automated tests cover fixtures and the response recorder. Engine and live integration checks are separate, documented in VERIFICATION.md. Unit tests alone do not establish detection accuracy or live capture.

## Acceptance checklist

- [ ] Install the selected engine and record its version and runtime.
- [ ] Define the lab interface, network boundary and traffic source.
- [ ] Validate configuration and local rules with the engine's own checks.
- [ ] Exercise custom rules using controlled traffic and preserve observed alert evidence.
- [ ] Include benign traffic checks to explain false positives and limitations.
- [ ] Demonstrate continuous live monitoring in the lab; offline replay alone is insufficient.
- [ ] Document and demonstrate a response mechanism (for example, local alert triage and incident recording).
- [ ] Provide reproducible setup, commands, expected outcomes and demo evidence.

Optional dashboard deferred. Target work dates: December 4-5, 2026. Final verification: December 9.
