"""Aggregate loader: lets `python -m unittest discover -s toolkits` run every toolkit suite."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for sub in sorted(p for p in ROOT.iterdir() if p.is_dir() and not p.name.startswith((".", "__"))):
        suite.addTests(unittest.defaultTestLoader.discover(str(sub), pattern="test_*.py", top_level_dir=str(sub)))
    return suite
