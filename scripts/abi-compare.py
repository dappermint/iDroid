#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""Compares the records of the ABI tests (tests/abi) from one kernel with the ones kept from
XNU (scripts/test-abi.sh runs the tests and calls this).

  scripts/abi-compare.py [--all] [--kernel NAME] [--deviations FILE] EXPECTED_DIR GOT_DIR TEST...

A record is a line "key: value". A test holds when it recorded the same keys in the same
order with the same values, up to its last one ("end: reached"). FILE lists the records in
which the kernel means to differ, a line each:

  test | key | this kernel's value | why

Such a record has to have exactly that value: a deviation that is not one any more (the
kernel answers as XNU now, or in a third way) fails as well, so the list cannot go stale.
With --all the tests named are all there are, and a line of FILE for any other test (one
removed or renamed since) fails too.
Exit status 1 when a test does not hold.
"""
import argparse
import difflib
import os
import sys


def records(path):
    """A file's records as (key, value) pairs, or None when there is no such file."""
    if not os.path.exists(path):
        return None
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line:
                key, _, value = line.partition(": ")
                out.append((key, value))
    return out


def deviations(path):
    """{test: {key: (value, why)}} of FILE."""
    out = {}
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|", 3)]
            if len(parts) != 4 or not all(parts):
                sys.exit(f"{path}:{number}: not 'test | key | value | why'")
            test, key, value, why = parts
            if key in out.setdefault(test, {}):
                sys.exit(f"{path}:{number}: {test}: '{key}' is listed twice")
            out[test][key] = (value, why)
    return out


def compare(test, expected, got, listed):
    """The lines that say what is wrong with `test`, and the deviations it used."""
    if expected is None:
        return ["no record of XNU's is kept for it (scripts/test-abi.sh record, on a Mac)"], []
    if not got:
        return ["it recorded nothing (did it run?)"], []
    wrong, used = [], []
    if [k for k, _ in expected] != [k for k, _ in got]:
        diff = difflib.unified_diff([f"{k}: {v}" for k, v in expected], [f"{k}: {v}" for k, v in got],
                                    "XNU", "here", lineterm="", n=1)
        return ["it recorded other keys, or stopped early:"] + ["  " + d for d in diff], []
    if len(set(k for k, _ in expected)) != len(expected):
        return ["a key is recorded twice: keys have to be unique within a test"], []
    if expected[-1] != ("end", "reached"):
        return ["XNU's kept record does not end with 'end: reached'"], []
    for (key, want), (_, have) in zip(expected, got):
        dev = listed.get(key)
        if dev is None:
            if have != want:
                wrong.append(f"{key}: XNU '{want}', here '{have}'")
        elif have == want:
            wrong.append(f"{key}: listed as a deviation, but it is XNU's '{want}' now: take it off the list")
        elif have != dev[0]:
            wrong.append(f"{key}: XNU '{want}', the deviation listed '{dev[0]}', here '{have}'")
        else:
            used.append(f"{key}: XNU '{want}', here '{have}' ({dev[1]})")
    for key in listed:
        if key not in dict(expected):
            wrong.append(f"{key}: listed as a deviation, but the test records no such key")
    return wrong, used


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", default="here", help="what ran the tests, for the messages")
    ap.add_argument("--deviations", metavar="FILE")
    ap.add_argument("--all", action="store_true", help="TEST... are all the tests there are")
    ap.add_argument("expected_dir")
    ap.add_argument("got_dir")
    ap.add_argument("tests", nargs="+")
    args = ap.parse_args()
    listed = deviations(args.deviations) if args.deviations else {}
    failed = False
    for test in args.tests:
        wrong, used = compare(test, records(os.path.join(args.expected_dir, test + ".txt")),
                              records(os.path.join(args.got_dir, test + ".txt")), listed.get(test, {}))
        print(f"{'FAILED ' if wrong else 'ok     '} abi {test}" + (f"  ({len(used)} listed deviations)" if used and not wrong else ""))
        for line in wrong:
            print(f"    {line}")
        for line in used:
            print(f"    deviation: {line}")
        failed |= bool(wrong)
    if args.all:
        for test in sorted(set(listed) - set(args.tests)):
            print(f"FAILED  abi {test}\n    {args.deviations} lists deviations of it, but there is no such test")
            failed = True
    if failed:
        print(f"the records of {args.kernel} are not XNU's (tests/abi/README.md)")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
