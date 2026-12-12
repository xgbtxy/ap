"""Replay a synthetic English VSTest log with a local ap binary. No .NET SDK needed."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def fixture():
    lines = ["Test run for Cart.Tests.dll (net8.0)"]
    lines += [f"  Passed Cart.Tests.Price({i}) [1 ms]" for i in range(200)]
    lines += [
        "  Failed Cart.Tests.RoundsHalfEven [4 ms]",
        "  Error Message:",
        "   Assert.Equal() Failure",
        "   Expected: 42",
        "   Actual:   41",
        "  Stack Trace:",
        "     at Cart.Tests.RoundsHalfEven() in Price.cs:line 87",
        "  Skipped Cart.Tests.Holiday [1 ms]",
        "Failed!  - Failed: 1, Passed: 200, Skipped: 1, Total: 202, Duration: 1 s - Cart.Tests.dll (net8.0)",
        "Test run for Stock.Tests.dll (net8.0)",
    ]
    lines += [f"  Passed Stock.Tests.Count({i}) [2 ms]" for i in range(300)]
    lines.append("Passed!  - Failed: 0, Passed: 300, Skipped: 0, Total: 300, Duration: 2 s - Stock.Tests.dll (net8.0)")
    return lines


def measure(binary, lines):
    # A fresh archive prevents a digest from a previous build masking a regression.
    with tempfile.TemporaryDirectory() as folder:
        def sieve(*args, data=None):
            return subprocess.run(
                [str(binary), "sieve", *args], input=data, cwd=folder,
                stdout=subprocess.PIPE, check=True, timeout=30,
            ).stdout.decode("utf-8")

        raw = ("\n".join(lines) + "\n").encode("utf-8")
        result = json.loads(sieve("pipe", "--json", data=raw))
        digest = result["rendered"]
        probe = sieve("peek", result["id"], "--lines", "118:119")
        if probe.splitlines() != [f"L{i}: {lines[i - 1]}" for i in (118, 119)]:
            raise RuntimeError("Original lines 118 and 119 did not round-trip")
        signals = {
            "counts": "passed=500, failed=1, skipped=1",
            "failure": "Cart.Tests.RoundsHalfEven",
            "expected": "Expected: 42",
            "actual": "Actual:   41",
            "source": "Price.cs:line 87",
        }
        missing = [key for key, value in signals.items() if value not in digest]
        print(json.dumps({"lines": len(lines), "input_bytes": len(raw),
                          "digest_bytes": result["digest_bytes"], "missing": missing,
                          "peek": "ok"}))
        return missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Path to the candidate ap binary")
    parser.add_argument("--before", type=Path, help="Optional baseline binary to measure first")
    args = parser.parse_args()
    lines = fixture()
    if args.before:
        measure(args.before.resolve(strict=True), lines)
    if measure(args.binary.resolve(strict=True), lines):
        raise SystemExit("Candidate digest lost a diagnostic")


if __name__ == "__main__":
    main()
