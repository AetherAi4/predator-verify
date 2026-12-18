"""CLI for the standalone Python coverage verifier."""
# SPDX-License-Identifier: MIT
import argparse
import os
import stat
import sys
from .coverage import verify_coverage, canonical, fingerprint, MAX_BYTES

def read_local(path, limit):
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("Expected regular file")
    with open(path, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected regular file")
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("Invalid input size")
    return data

def main(argv=None):
    parser = argparse.ArgumentParser(description="Independent offline Predator Verify v1 coverage")
    parser.add_argument("command", choices=["coverage"])
    parser.add_argument("history")
    parser.add_argument("--trusted-key", required=True)
    parser.add_argument("--pins", required=True)
    parser.add_argument("--json", action="store_true", help="Canonical JSON (always used)")
    args = parser.parse_args(argv)
    try:
        report = verify_coverage(read_local(args.history,MAX_BYTES), read_local(args.pins,8192), read_local(args.trusted_key,4096))
        data = canonical(report)
        if len(data)>MAX_BYTES:
            raise ValueError("Report too large")
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, OverflowError):
        sys.stderr.write("Coverage review refused: check the supplied history, separately held site pins, key, times and format. No report emitted.\n")
        return 1
    sys.stdout.buffer.write(data+b"\n")
    sys.stderr.write("Canonical report SHA-256: "+fingerprint(report)+"\n")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
