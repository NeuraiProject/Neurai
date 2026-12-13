#!/usr/bin/env python3
"""Compare C7 wallet proof times with public TEST files on Linux."""
import argparse
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import time


def measure(binary, directory):
    env = dict(os.environ, NEURAI_C7_TEST_DIR=str(directory))
    env.pop("NEURAI_C7_EXTENDED", None)
    command = [str(binary.resolve()), "-t", "privacy_c7_tests/c7_test_proofs",
               "-l", "message", "--color_output=no"]
    start = time.monotonic()
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as process:
        output = process.stdout.read()
        # Per-child usage. RUSAGE_CHILDREN would retain earlier peak RSS values.
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
        if process.returncode:
            raise SystemExit(output)
    result = {"wall_s": time.monotonic() - start, "cpu_s": usage.ru_utime + usage.ru_stime,
              "peak_kib": usage.ru_maxrss}
    rows = re.findall(r"^(D|T2|W) witness/prove/verify ms (\S+) / (\S+) / (\S+)", output, re.MULTILINE)
    if [row[0] for row in rows] != ["D", "T2", "W"]:
        raise SystemExit("Expected three completed C7 proofs\n" + output)
    for op, witness, prove, verify in rows:
        values = [float(witness), float(prove), float(verify)]
        for stage, value in zip(("witness", "prove", "verify", "total"), values + [sum(values)]):
            result[f"{op}_{stage}_ms"] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory with c7-testnet.json and public TEST files")
    parser.add_argument("--binary", type=Path, default=Path("src/test/test_neurai"))
    parser.add_argument("--baseline", type=Path, help="optional previous test_neurai executable")
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    binaries = {"candidate": args.binary}
    if args.baseline:
        binaries["baseline"] = args.baseline
    samples = {name: [] for name in binaries}
    for index in range(args.rounds):
        for name in (binaries if index % 2 else reversed(binaries)):
            row = measure(binaries[name], args.directory)
            samples[name].append(row)
            print(json.dumps({"round": index + 1, "build": name, **row}), flush=True)
    for name, rows in samples.items():
        medians = {k: round(statistics.median(row[k] for row in rows), 3) for k in rows[0]}
        print(json.dumps({"median": name, **medians}))


if __name__ == "__main__":
    main()
