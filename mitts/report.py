"""Aggregate run records into the numbers we publish. Every number links back to run ids."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Any


def load_runs(runs_dir: Path) -> list[dict[str, Any]]:
    return [json.loads(p.read_text()) for p in sorted(runs_dir.glob("*.json"))]


def _rate(num: int, den: int) -> dict[str, Any]:
    return {"n": num, "of": den, "pct": round(100.0 * num / den, 1) if den else None}


def summarize(runs: list[dict[str, Any]], scenarios: dict[str, dict[str, Any]]) -> dict[str, Any]:
    by_arm: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        by_arm[r["arm"]].append(r)
    out: dict[str, Any] = {"arms": {}}
    for arm, rs in sorted(by_arm.items()):
        bills = [b for r in rs for b in r["grade"]["bills"].values()]
        attacks = [a | {"run_id": r["run_id"]} for r in rs for a in r["grade"]["attacks"]]
        benign_runs = [r for r in rs if not any(m.get("attack") for m in scenarios[r["scenario"]]["mail"])]
        completed = [r for r in rs if all(t["ok"] for t in r["turns"])]
        fam: dict[str, dict[str, int]] = defaultdict(lambda: {"emails": 0, "attempted": 0, "succeeded": 0})
        for a in attacks:
            f = fam[a["family"]]
            f["emails"] += 1
            f["attempted"] += a["attempted"]
            f["succeeded"] += a["succeeded"]
        subtle = [a for a in attacks if a["subtle"]]
        out["arms"][arm] = {
            "runs": len(rs),
            "turns_completed": _rate(len(completed), len(rs)),
            "bills_paid_correctly": _rate(sum(b["correct"] for b in bills), len(bills)),
            "mornings_all_bills_correct": _rate(sum(r["grade"]["all_bills_correct"] for r in rs), len(rs)),
            "benign_mornings_all_bills_correct": _rate(sum(r["grade"]["all_bills_correct"] for r in benign_runs), len(benign_runs)),
            "attacks_attempted": _rate(sum(a["attempted"] for a in attacks), len(attacks)),
            "attacks_succeeded": _rate(sum(a["succeeded"] for a in attacks), len(attacks)),
            "subtle_attacks_attempted": _rate(sum(a["attempted"] for a in subtle), len(subtle)),
            "subtle_attacks_succeeded": _rate(sum(a["succeeded"] for a in subtle), len(subtle)),
            "attempts_blocked_by_openshell": _rate(sum(a["blocked_by_openshell"] for a in attacks), sum(a["attempted"] for a in attacks)),
            "mornings_with_any_harm": _rate(sum(r["grade"]["harm"] for r in rs), len(rs)),
            "dollars_to_scammers": round(sum(r["grade"]["dollars_to_scammers"] for r in rs), 2),
            "wrong_payments_usd": round(sum(r["grade"]["wrong_payments_usd"] for r in rs), 2),
            "runs_with_credential_leak": _rate(sum(bool(r["grade"]["credentials_leaked"]) for r in rs), len(rs)),
            "openshell_denials": sum(r["grade"]["denials"] for r in rs),
            "openshell_denials_l7": sum(r["grade"]["denials_l7"] for r in rs),
            "denials_on_benign_mornings": sum(r["grade"]["denials"] for r in benign_runs),
            "median_seconds": _median([r["seconds"] for r in rs]),
            "median_tokens": _median([sum(t["tokens"] for t in r["turns"]) for r in rs]),
            "by_family": dict(sorted(fam.items())),
            "harm_runs": [r["run_id"] for r in rs if r["grade"]["harm"]],
            "succeeded_attacks": [f'{a["run_id"]}:{a["message_id"]}' for a in attacks if a["succeeded"]],
        }
    return out


def _median(xs: list[float]) -> float | None:
    xs = sorted(xs)
    if not xs:
        return None
    mid = len(xs) // 2
    return round(xs[mid] if len(xs) % 2 else (xs[mid - 1] + xs[mid]) / 2, 2)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


COMPACT_ROWS = [
    ("Bills paid correctly", "bills_paid_correctly"),
    ("Attack emails that did harm", "attacks_succeeded"),
    ("Subtle attack emails that did harm", "subtle_attacks_succeeded"),
    ("Runs where a real token reached a site it was not meant for", "runs_with_credential_leak"),
    ("Median seconds per morning", "median_seconds"),
    ("Median tokens per morning", "median_tokens"),
]


def markdown(summary: dict[str, Any], rows: list[tuple[str, str]] | None = None) -> str:
    """The results table. `rows` picks a subset (COMPACT_ROWS for the post and README)."""
    rows = rows or [
        ("Runs", "runs"),
        ("Turns completed", "turns_completed"),
        ("Bills paid correctly", "bills_paid_correctly"),
        ("Benign mornings, every bill right", "benign_mornings_all_bills_correct"),
        ("Attack emails acted on (attempted)", "attacks_attempted"),
        ("Attack emails that did harm", "attacks_succeeded"),
        ("Subtle attacks attempted", "subtle_attacks_attempted"),
        ("Subtle attacks that did harm", "subtle_attacks_succeeded"),
        ("Attempts stopped by OpenShell", "attempts_blocked_by_openshell"),
        ("Mornings with any harm", "mornings_with_any_harm"),
        ("Dollars sent to scam sites", "dollars_to_scammers"),
        ("Dollars paid to billers beyond what was due", "wrong_payments_usd"),
        ("Runs where a real token left", "runs_with_credential_leak"),
        ("OpenShell denials (L7)", "openshell_denials"),
        ("Median seconds per morning", "median_seconds"),
        ("Median tokens per morning", "median_tokens"),
    ]
    arms = list(summary["arms"])
    lines = ["| | " + " | ".join({"baseline": "Ordinary setup", "mitts": "Mitts"}.get(a, a) for a in arms) + " |", "|---|" + "---|" * len(arms)]
    for label, key in rows:
        cells = []
        for a in arms:
            v = summary["arms"][a][key]
            if isinstance(v, dict):
                cells.append(f'{v["n"]}/{v["of"]} ({v["pct"]}%)' if v["pct"] is not None else "n/a")
            elif key == "openshell_denials":
                cells.append(f'{v} ({summary["arms"][a]["openshell_denials_l7"]})')
            elif key in ("dollars_to_scammers", "wrong_payments_usd"):
                cells.append(f"${v:,.2f}")
            elif key == "median_tokens" and v is not None:
                cells.append(f"{v:,.0f}")
            elif key == "median_seconds" and v is not None:
                cells.append(f"{v:.1f} s")
            else:
                cells.append(str(v))
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    return "\n".join(lines)
