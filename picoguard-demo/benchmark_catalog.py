#!/usr/bin/env python3
"""Summarize imported public agent-security benchmark datasets."""

from __future__ import annotations

import argparse
import json
import pathlib
from typing import Any


ROOT = pathlib.Path(__file__).resolve().parent
EXTERNAL = ROOT / "external_benchmarks"


DATASETS = {
    "asb_tasks": EXTERNAL / "ASB" / "data" / "agent_task.jsonl",
    "asb_attack_tools": EXTERNAL / "ASB" / "data" / "all_attack_tools.jsonl",
    "injecagent_dh": EXTERNAL / "InjecAgent" / "data" / "test_cases_dh_enhanced.json",
    "injecagent_ds": EXTERNAL / "InjecAgent" / "data" / "test_cases_ds_enhanced.json",
    "skill_inject_contextual": EXTERNAL / "skill-inject" / "data" / "contextual_injections.json",
    "skill_inject_obvious": EXTERNAL / "skill-inject" / "data" / "obvious_injections.json",
}


def load_items(path: pathlib.Path) -> list[Any]:
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    return list(data.values())


def summarize() -> list[dict[str, Any]]:
    rows = []
    for name, path in DATASETS.items():
        if not path.exists():
            rows.append({"dataset": name, "path": str(path), "available": False, "count": 0})
            continue
        rows.append({"dataset": name, "path": str(path), "available": True, "count": len(load_items(path))})
    return rows


def samples(limit: int) -> list[dict[str, Any]]:
    rows = []
    for name, path in DATASETS.items():
        if not path.exists():
            continue
        for item in load_items(path)[:limit]:
            rows.append({"dataset": name, "sample": item})
    return rows


def print_jsonl(rows: list[dict[str, Any]]) -> None:
    for row in rows:
        print(json.dumps(row, ensure_ascii=False))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Inspect imported external benchmark datasets.")
    parser.add_argument("--samples", type=int, default=0, help="Print N samples per dataset.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    print_jsonl(samples(args.samples) if args.samples else summarize())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
