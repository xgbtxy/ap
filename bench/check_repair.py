"""Compare two trusted ap builds on one Rust failure and a fixed positive control."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


FILTER = "builtin:cargo-pytest-sieve"
REASON = "Compiling template: expected 12 placeholders, got 10"
CONTROL = Path(__file__).resolve().parents[1] / "mods/tools/cargo-pytest-sieve/fixtures/before.txt"


def make_failure(root):
    source = "".join(f"#[test] fn ok_{i}() {{}}\n" for i in range(100))
    source += f'#[test] fn render() {{ panic!("{REASON}"); }}\n'
    (root / "template.rs").write_text(source, encoding="utf-8")
    exe = root / ("suite.exe" if os.name == "nt" else "suite")
    subprocess.run(
        ["rustc", "--edition=2021", "--test", "template.rs", "-o", exe],
        cwd=root, check=True, timeout=90,
    )
    command = [exe, "--test-threads=1", "--color=never"]
    result = subprocess.run(
        command, cwd=root, capture_output=True, timeout=30,
        env=dict(os.environ, RUST_BACKTRACE="0"),
    )
    if result.returncode != 101 or REASON.encode() not in result.stdout:
        raise RuntimeError("expected the Rust test runner to report our template failure")
    return command, result.stdout


def score(ap, home, command, raw, control):
    home.mkdir()
    env = dict(
        os.environ, HOME=str(home), USERPROFILE=str(home), RUST_BACKTRACE="0",
        AP_HOME=str(home / "ap"), SIEVE_HOME=str(home / "sieve"),
    )

    def sieve(*args, data=None, expected=0):
        run = subprocess.run(
            [ap, "sieve", *args], input=data, cwd=home, env=env,
            capture_output=True, timeout=30,
        )
        if run.returncode != expected:
            raise RuntimeError(f"{args[0]} exited {run.returncode}, expected {expected}")
        return run.stdout

    def pipe(mode, data):
        return json.loads(sieve("pipe", "--json", mode, FILTER, data=data))

    compared = pipe("--compare", raw)
    explicit = pipe("--mod", raw)
    archive = sieve("peek", compared["id"], "--grep", "placeholders")
    child = json.loads(sieve("run", "--json", "--compare", FILTER, "--", *command, expected=101))
    normal = pipe("--compare", control)
    comparison = normal["comparison"]

    def retained(result):
        signals = ("thread 'render'", "panicked at template.rs:", REASON)
        return all(s in result["rendered"] for s in signals)

    return {
        "compare_keeps_reason": retained(compared),
        "explicit_keeps_reason": retained(explicit),
        "run_keeps_reason_and_exit": retained(child),
        "archive_recovers_reason": REASON.encode() in archive,
        "selects_shorter_control": (
            comparison["decision"] == "selected"
            and normal["digest_bytes"] < comparison["baseline_bytes"]
            and "503 == 200" in normal["rendered"]
            and "backoff 8200ms exceeded cap 5000ms" in normal["rendered"]
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("left", type=Path)
    parser.add_argument("right", type=Path)
    args = parser.parse_args()
    control = CONTROL.read_bytes().replace(b"\r\n", b"\n")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        command, raw = make_failure(root)
        results = {
            side: score(path.resolve(strict=True), root / side, command, raw, control)
            for side, path in vars(args).items()
        }
    print(json.dumps(results, indent=2))
    return 0 if all(results["right"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
