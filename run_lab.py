"""Run the external Suricata engine with this repository's isolated lab policy."""

import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def engine_command(engine, log_dir):
    command = [str(engine), "-c", str(ROOT / "config" / "suricata.yaml"),
               "-S", str(ROOT / "rules" / "local.rules"), "-l", str(log_dir),
               "--init-errors-fatal", "--runmode", "single",
               "--set", f"threshold-file={ROOT / 'rules' / 'threshold.config'}"]
    for setting, filename in (("classification-file", "classification.config"),
                              ("reference-config-file", "reference.config")):
        packaged = engine.parent / filename
        if packaged.is_file():
            command += ["--set", f"{setting}={packaged}"]
    return command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, type=Path, help="Path to suricata.exe or suricata")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--read", type=Path)
    mode.add_argument("--interface", help="Authorized lab interface; use Npcap loopback for local demo")
    parser.add_argument("--log-dir", type=Path, required=True, help="New output directory; existing paths refused")
    parser.add_argument("--bpf", help="Optional libpcap capture filter, e.g. udp port 9999")
    args = parser.parse_args()
    engine = args.engine.resolve()
    if not engine.is_file():
        parser.error("engine executable does not exist")
    if args.read and not args.read.is_file():
        parser.error("input capture does not exist")
    try:
        args.log_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        parser.error("log directory already exists; choose a new path to keep runs separate")
    command = engine_command(engine, args.log_dir.resolve())
    if args.check:
        command.append("-T")
    elif args.read:
        command += ["-r", str(args.read.resolve())]
    else:
        command += ["--pcap=" + args.interface]
    if args.bpf:
        command.append(args.bpf)
    try:
        result = subprocess.run(command, check=False)
    except OSError as exc:
        parser.exit(1, f"Cannot start Suricata: {exc}\n")
    except KeyboardInterrupt:
        return 130
    if result.returncode:
        parser.exit(1, f"Suricata failed (exit {result.returncode}); check runtime DLLs and logs.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
