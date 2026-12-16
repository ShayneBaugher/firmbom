#!/usr/bin/env python3
"""Rebuilds the fixtures of tests/test_cod_*.py with the reference tools (run in a Linux shell, from this directory):

    python3 make.py            # all groups
    python3 make.py lzip xz    # chosen groups

Every fixture is a compressed form of tests/test_cod_support.payload() (or of a named part of it); the tests decode it
with firmbom and compare the SHA-256 with the payload's. Tool versions are in README.md.
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
from test_cod_support import payload  # noqa: E402

OUT = HERE
W = os.path.join(HERE, "_work")
GROUPS = {}


def group(fn):
    GROUPS[fn.__name__] = fn
    return fn


def put(name, data):
    open(os.path.join(OUT, name), "wb").write(data)


def run(cmd, data=None, cwd=None):
    r = subprocess.run(cmd, shell=True, input=data, capture_output=True, cwd=cwd or W, executable="/bin/bash")
    if r.returncode:
        raise SystemExit(f"failed: {cmd}\n{r.stderr.decode()}")
    return r.stdout


@group
def lzip():
    p = payload()
    put("p.lz", run("lzip -9 -c", p))
    h = len(p) // 2
    put("p_multi.lz", run("lzip -c", p[:h]) + run("lzip -c", p[h:]))
    put("p_plz.lz", run("plzip -c -B 8192", p))


if __name__ == "__main__":
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(W)
    for g in (sys.argv[1:] or sorted(GROUPS)):
        GROUPS[g]()
    shutil.rmtree(W, ignore_errors=True)
