#!/usr/bin/env python3
"""Cost of the packages that only the impersonate feature needs, from cargo's timings.

  python3 cost-by-package.py        after measure-cost.sh
"""
import glob
import json
import os
import re

here = os.path.dirname(os.path.abspath(__file__))


def units(features):
    page = glob.glob(f"{here}/target/cost/{features}/cargo-timings/cargo-timing-*.html")[0]
    with open(page) as file:
        text = file.read()
    return json.loads(re.search(r"const UNIT_DATA = (\[.*?\]);\n", text, re.S).group(1))


def key(unit):
    return unit["name"], unit["version"]


plain, full = units("none"), units("impersonate")
only = {key(unit) for unit in full} - {key(unit) for unit in plain}
extra = [unit for unit in full if key(unit) in only]
total = sum(unit["duration"] for unit in full)
part = sum(unit["duration"] for unit in extra)
print(f"{len(only)} packages only with the feature: {part:.0f} of {total:.0f} s of unit time, {part / total:.0%}")
for unit in sorted(extra, key=lambda unit: -unit["duration"])[:12]:
    print(f"  {unit['duration']:7.1f} s  {unit['name']} {unit['version']} {unit.get('target', '')}")
for name in ("teapot-impersonate", "teapot-engine", "teapot"):
    print(name, *(f"{sum(u['duration'] for u in run if u['name'] == name):.1f} s" for run in (plain, full)))
