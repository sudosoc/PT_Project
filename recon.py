#!/usr/bin/env python3
"""ReconKit launcher:  python recon.py --help"""
import sys

if sys.version_info < (3, 9):
    sys.exit("ReconKit needs Python 3.9 or newer.")

from reconkit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
