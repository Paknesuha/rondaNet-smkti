from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from ..results import Finding


def parser(doc: str) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=doc)
    ap.add_argument("--out", required=True, help="Berkas JSON untuk temuan")
    return ap


def save(path: str, findings: list[Finding]) -> None:
    Path(path).write_text(json.dumps([asdict(f) for f in findings], ensure_ascii=False))
    print(f"\n{len(findings)} temuan dicatat." if findings else "\nTidak ada temuan.")
