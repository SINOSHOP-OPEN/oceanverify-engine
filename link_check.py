# -*- coding: utf-8 -*-
"""CLI entry point for the reachability probe (OVE-12).

Thin wrapper: the classification logic lives in oceanverify/link_check.py so it
is importable as a package module from any working directory (CI-safe).
"""
import sys
from oceanverify.link_check import run
from pathlib import Path

if __name__ == "__main__":
    sys.exit(run(Path(__file__).resolve().parent / "registry" / "projects.json"))
