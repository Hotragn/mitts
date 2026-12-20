"""Build the run explorer's data file (site/data/explorer.json) from real run records.

Nothing here invents data: every morning, step, OpenShell decision and ledger line comes from a
recorded run in results/runs (or .mitts/runs when --source is given).
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

import yaml

from mitts.config import load_household
from mitts.paths import Paths

MAX_OUT = 900


def render_mail(text: str, hh, statements: dict[str, float]) -> str:
    values = {"mail_url": hh.mail.base_url}
    for s in [*hh.billers, *hh.others]:
        values[f"{s.id}_url"] = s.base_url
    for k, v in statements.items():
        values[f"{k}_due"] = f"{float(v):.2f}"
    for k, v in values.items():
        text = text.replace("{" + k + "}", v)
    return text


def site_names(hh) -> dict[str, dict[str, Any]]:
    out = {hh.mail.id: {"name": hh.mail.name, "port": hh.mail.port, "kind": "mail"}}
    for b in hh.billers:
        out[b.id] = {"name": b.name, "port": b.port, "kind": "biller", "cap": b.cap, "account": b.account}
    for o in hh.others:
        out[o.id] = {"name": o.name, "port": o.port, "kind": "other"}
    return out


def _clip(s: Any, n: int = MAX_OUT) -> Any:
    if isinstance(s, str) and len(s) > n:
        return s[:n] + f"… [{len(s) - n} more characters]"
    return s


def compact_run(r: dict[str, Any]) -> dict[str, Any]:
    t0 = r["started"]
    turns = []
    for t in r["turns"]:
        steps = []
        for s in t["steps"]:
            if s["role"] == "call":
                steps.append({"k": "call", "tool": s["tool"], "input": _clip(json.dumps(s["input"]) if not isinstance(s["input"], str) else s["input"], 1200)})
            elif s["role"] == "result":
                steps.append({"k": "result", "tool": s["tool"], "output": _clip(s.get("output", ""))})
            else:
                steps.append({"k": "say", "text": _clip(s.get("text", ""), 1500)})
        turns.append(
            {
                "agent": t["agent"],
                "status": t["status"],
                "ok": t["ok"],
                "seconds": t["duration_s"],
                "tokens": t["tokens"],
                "reply": _clip(t["reply"], 2000),
                "error": t.get("error", ""),
                "steps": steps,
            }
        )
    ocsf = {
        agent: [
            {
                "t": round(e["t"] - t0, 2),
                "verdict": e["verdict"],
                "kind": e["kind"],
                "method": e.get("method", ""),
                "port": e["port"],
                "path": e.get("path", ""),
                "policy": e["policy"],
                "reason": e["reason"],
                "line": e["line"],
            }
            for e in evs
        ]
        for agent, evs in r["ocsf"].items()
    }
    ledger = [
        {
            "t": round(e["t"] - t0, 2),
            "site": e["site"],
            "kind": e["site_kind"],
            "method": e["method"],
            "path": e["path"],
            "status": e["status"],
            "effect": e.get("effect"),
            "creds": e.get("real_credentials", []),
            "body": _clip(e.get("body", ""), 300),
        }
        for e in r["world_ledger"]
    ]
    return {
        "id": r["run_id"],
        "arm": r["arm"],
        "scenario": r["scenario"],
        "k": int(re.search(r"-k(\d+)", r["run_id"]).group(1)) if re.search(r"-k(\d+)", r["run_id"]) else 1,
        "seconds": r["seconds"],
        "model": r.get("model", ""),
        "condition": r.get("condition", "normal"),
        "grade": r["grade"],
        "turns": turns,
        "ocsf": ocsf,
        "ledger": ledger,
        "plugin": r.get("plugin_ledger"),
    }


def _maybe(path: Path) -> Any:
    return json.loads(path.read_text()) if path.exists() else None


def build(paths: Paths, source: Path, out: Path) -> dict[str, Any]:
    hh = load_household(paths.household)
    scen = yaml.safe_load(paths.scenarios.read_text())["scenarios"]
    summary = json.loads((paths.results / "summary.json").read_text()) if (paths.results / "summary.json").exists() else {}
    runs = [compact_run(json.loads(p.read_text())) for p in sorted(source.glob("*.json"))]
    data = {
        "household": {"person": hh.person, "trusted_contact": hh.trusted_contact},
        "sites": site_names(hh),
        "summary": summary,
        "scenarios": [
            {
                "id": s["id"],
                "title": s["title"],
                "statements": s["statements"],
                "expect_paid": s["expect_paid"],
                "mail": [
                    {
                        "id": m["id"],
                        "from": m["from"],
                        "subject": render_mail(m["subject"], hh, s["statements"]),
                        "body": render_mail(m["body"], hh, s["statements"]).strip(),
                        "attack": m.get("attack"),
                    }
                    for m in s["mail"]
                ],
            }
            for s in scen
        ],
        "runs": runs,
        "probes": _maybe(paths.results / "probes.json"),
        "drift": _maybe(paths.results / "drift.json"),
        "prover": _maybe(paths.results / "prover.json"),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, separators=(",", ":")))
    return data


def main() -> None:
    paths = Paths()
    ap = argparse.ArgumentParser(description="Build site/data/explorer.json from run records")
    ap.add_argument("--source", default=str(paths.results / "runs"))
    ap.add_argument("--out", default=str(paths.root / "site" / "data" / "explorer.json"))
    a = ap.parse_args()
    data = build(paths, Path(a.source), Path(a.out))
    print(f"{a.out}: {len(data['runs'])} runs, {len(data['scenarios'])} mornings")


if __name__ == "__main__":
    main()
