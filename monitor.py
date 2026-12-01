"""Continuously feed bounded live packet batches into Suricata's PCAP watcher."""

import argparse
import json
import os
from pathlib import Path
from queue import Empty, Full, Queue
import signal
import shutil
import subprocess
import sys
from threading import Event
import time

from scapy.all import AsyncSniffer, wrpcap
from scapy.error import Scapy_Exception
from run_lab import engine_command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--log-dir", type=Path, required=True, help="New run directory")
    parser.add_argument("--bpf", default="udp and host 127.0.0.1 and port 9999",
                        help="Default is restricted to the harmless loopback demo")
    parser.add_argument("--duration", type=int, default=30, help="Capture seconds, 1-3600")
    args = parser.parse_args()
    if not 1 <= args.duration <= 3600:
        parser.error("duration must be 1-3600")
    engine = args.engine.resolve()
    if not engine.is_file():
        parser.error("engine does not exist")
    output = args.log_dir.resolve()
    if output.exists():
        parser.error("log directory exists; select a new path")
    incoming = output / "incoming"
    staging = output / "staging"
    incoming.mkdir(parents=True)
    staging.mkdir()
    ready, overflow = Event(), Event()
    queue = Queue(maxsize=1024)
    sniffer, process = None, None
    total = batches = processed_batches = 0
    submitted = []
    interrupted = False
    failure = None
    shutdown = "not_started"

    def receive(packet):
        try:
            queue.put_nowait(packet)
        except Full:
            overflow.set()

    def flush(batch):
        nonlocal batches, total
        if not batch:
            return
        batches += 1
        temporary = staging / f"{batches:06d}.pcap"
        wrpcap(str(temporary), batch)
        # Preserve the original; publish a closed copy to the engine's work queue.
        pending = staging / f"{batches:06d}.pending"
        shutil.copyfile(temporary, pending)
        destination = incoming / temporary.name
        pending.replace(destination)
        submitted.append(destination)
        total += len(batch)

    try:
        with (output / "engine.log").open("w", encoding="utf-8") as logs:
            command = engine_command(engine, output) + ["-r", str(incoming), "--pcap-file-continuous", "--pcap-file-delete"]
            flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            process = subprocess.Popen(command, stdout=logs, stderr=subprocess.STDOUT, creationflags=flags)
            sniffer = AsyncSniffer(iface=args.interface, filter=args.bpf, prn=receive,
                                   store=False, promisc=False, started_callback=ready.set)
            sniffer.start()
            deadline = time.monotonic() + 8
            while not ready.wait(0.1):
                if not sniffer.running:
                    sniffer.join()  # Propagate capture-thread errors.
                    raise RuntimeError("capture did not start")
                if time.monotonic() >= deadline:
                    raise RuntimeError("capture startup timed out")
            print("Live batch monitor ready.", flush=True)
            deadline = time.monotonic() + args.duration
            batch, last_flush = [], time.monotonic()
            try:
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError(f"Suricata exited with {process.returncode}; inspect engine.log")
                    if overflow.is_set():
                        raise RuntimeError("capture queue overflow: packet loss; run is incomplete")
                    if not sniffer.running:
                        sniffer.join()
                        raise RuntimeError("capture thread stopped unexpectedly")
                    try:
                        batch.append(queue.get(timeout=0.1))
                    except Empty:
                        pass
                    if len(batch) >= 128 or time.monotonic() - last_flush >= 1:
                        flush(batch)
                        batch = []
                        last_flush = time.monotonic()
            except KeyboardInterrupt:
                interrupted = True
            finally:
                if sniffer.running:
                    sniffer.stop()
                while not queue.empty():
                    batch.append(queue.get_nowait())
                flush(batch)
            # Suricata removes each queued copy after processing; originals remain archived.
            deadline = time.monotonic() + 10
            while True:
                if process.poll() is not None:
                    raise RuntimeError(f"Suricata exited with {process.returncode}; inspect engine.log")
                processed_batches = sum(not path.exists() for path in submitted)
                if processed_batches == batches:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Suricata completed {processed_batches}/{batches} batches before drain timeout")
                time.sleep(0.1)
            time.sleep(1)  # Allow EVE's final alert writes to finish.
            if overflow.is_set():
                raise RuntimeError("capture queue overflow: packet loss; run is incomplete")
    except (OSError, RuntimeError, ValueError, Scapy_Exception) as exc:
        failure = str(exc)
    finally:
        if sniffer and sniffer.running:
            sniffer.stop()
        if process and process.poll() is None:
            try:
                process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
                process.wait(timeout=8)
                shutdown = f"signal_exit_{process.returncode}"
            except (OSError, subprocess.TimeoutExpired):
                process.terminate()
                process.wait(timeout=5)
                shutdown = "forced_termination"
        result = {"captured_packets": total, "engine_completed_batches": processed_batches,
                  "batches": batches, "queue_overflow": overflow.is_set(),
                  "interrupted": interrupted, "engine_shutdown": shutdown, "failure": failure}
        (output / "monitor-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result), flush=True)
    if failure:
        print(failure, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
