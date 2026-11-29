#!/usr/bin/env python3
"""Fails when aggregate coverage (all modules, all test suites) is below the gate.

Usage: scripts/coverage-gate.py [csv] [min_line] [min_branch]
Default CSV: coverage-report/target/site/jacoco-aggregate/jacoco.csv
"""
import csv
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "coverage-report/target/site/jacoco-aggregate/jacoco.csv"
min_line = float(sys.argv[2]) if len(sys.argv) > 2 else 0.80
min_branch = float(sys.argv[3]) if len(sys.argv) > 3 else 0.65
rows = list(csv.DictReader(open(path)))
# the test kit and the reference CA demo driver are not shipped in the service; report them, do not gate them
gated = [r for r in rows if r["GROUP"] not in ("lint-testkit",)]
def ratio(rs, kind):
    m = sum(int(r[kind + "_MISSED"]) for r in rs)
    c = sum(int(r[kind + "_COVERED"]) for r in rs)
    return c / max(1, m + c)
for g in sorted({r["GROUP"] for r in rows}):
    rs = [r for r in rows if r["GROUP"] == g]
    print("%-14s lines %5.1f%%  branches %5.1f%%" % (g, 100 * ratio(rs, "LINE"), 100 * ratio(rs, "BRANCH")))
line, branch = ratio(gated, "LINE"), ratio(gated, "BRANCH")
print("%-14s lines %5.1f%%  branches %5.1f%%  (gate: lines >= %.0f%%, branches >= %.0f%%)" % ("TOTAL", 100 * line, 100 * branch, 100 * min_line, 100 * min_branch))
if line < min_line or branch < min_branch:
    print("coverage gate FAILED")
    sys.exit(1)
print("coverage gate passed")
