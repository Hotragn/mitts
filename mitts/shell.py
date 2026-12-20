"""A thin, typed wrapper around the `openshell` and `openshell-prover` command-line tools.

Mitts never talks to the OpenShell gateway any other way, so every action here is one a
person could repeat by hand. Secrets are passed through the environment of the child process
(`--credential NAME` reads NAME from env), never on a command line.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


class ShellError(RuntimeError):
    pass


def _profile_key(p: dict[str, Any]) -> tuple:
    """The parts of a provider profile that change what a sandbox may do."""
    eps = sorted(
        (e["host"], int(e["port"]), e.get("enforcement", ""), str(sorted((r["allow"]["method"], r["allow"]["path"]) for r in e.get("rules", []))))
        for e in p.get("endpoints", [])
    )
    bins = sorted(b if isinstance(b, str) else b["path"] for b in p.get("binaries", []))
    envs = sorted(v for c in p.get("credentials", []) for v in c.get("env_vars", []))
    return (tuple(eps), tuple(bins), tuple(envs), p.get("description", ""))


@dataclass
class OpenShell:
    command: str = "openshell"
    prover: str = "openshell-prover"

    def run(self, *args: str, env: dict[str, str] | None = None, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
        full_env = dict(os.environ)
        if env:
            full_env.update(env)
        proc = subprocess.run([self.command, *args], capture_output=True, text=True, env=full_env, timeout=timeout)
        if check and proc.returncode != 0:
            raise ShellError(f"openshell {' '.join(args[:3])} failed: {(proc.stderr or proc.stdout).strip()[:400]}")
        return proc

    # ---- provider profiles and providers -------------------------------------------------------

    def profile_exists(self, profile_id: str) -> bool:
        listed = self.run("provider", "profile", "list", check=False).stdout.split()
        return profile_id in listed

    def export_profile(self, profile_id: str) -> dict[str, Any] | None:
        proc = self.run("provider", "profile", "export", "--global", profile_id, check=False)
        return yaml.safe_load(proc.stdout) if proc.returncode == 0 else None

    def put_profile(self, profile: dict[str, Any], path: Path) -> str:
        """Import the profile, or update it in place when billers.yaml changed (idempotent)."""
        path.parent.mkdir(parents=True, exist_ok=True)
        current = self.export_profile(profile["id"])
        if current is None:
            path.write_text(yaml.safe_dump(profile, sort_keys=False))
            self.run("provider", "profile", "import", "--global", "--file", str(path))
            return "imported"
        if _profile_key(current) == _profile_key(profile):
            path.write_text(yaml.safe_dump(profile, sort_keys=False))
            return "unchanged"
        doc = {"resource_version": current.get("resource_version", 1), **profile}
        path.write_text(yaml.safe_dump(doc, sort_keys=False))
        self.run("provider", "profile", "update", "--global", "--file", str(path), profile["id"])
        return "updated"

    def provider_exists(self, name: str) -> bool:
        return self.run("provider", "get", name, check=False).returncode == 0

    def put_provider(self, name: str, profile_id: str, secret_env: str, secret: str) -> str:
        env = {secret_env: secret}
        if self.provider_exists(name):
            self.run("provider", "update", name, "--credential", secret_env, env=env)
            return "updated"
        self.run("provider", "create", "--name", name, "--type", profile_id, "--credential", secret_env, env=env)
        return "created"

    def delete_provider(self, name: str) -> None:
        self.run("provider", "delete", name, check=False)

    # ---- sandboxes -----------------------------------------------------------------------------

    def sandbox_names(self) -> list[str]:
        out = self.run("sandbox", "list").stdout.splitlines()
        return [line.split()[0] for line in out[1:] if line.strip()]

    def sandbox_providers(self, sandbox: str) -> list[str]:
        out = self.run("sandbox", "provider", "list", sandbox).stdout.splitlines()
        return [line.split()[0] for line in out[1:] if line.strip() and not line.startswith("No ")]

    def attach(self, sandbox: str, provider: str) -> None:
        try:
            self.run("sandbox", "provider", "attach", sandbox, provider, "--wait", timeout=180)
        except ShellError as e:
            # 0.1.12 can report "provider readiness wait did not complete" for an attach that did land.
            if "readiness wait" not in str(e) or provider not in self.sandbox_providers(sandbox):
                raise

    def detach(self, sandbox: str, provider: str) -> None:
        self.run("sandbox", "provider", "detach", sandbox, provider, check=False, timeout=180)

    def sandbox_info(self, sandbox: str) -> dict[str, Any]:
        return json.loads(self.run("sandbox", "get", sandbox, "-o", "json").stdout)

    def effective_policy(self, sandbox: str) -> dict[str, Any]:
        """The fully composed policy the sandbox enforces, including provider rules."""
        text = self.run("sandbox", "get", sandbox, "--policy-only").stdout
        return yaml.safe_load(text)

    def set_policy(self, sandbox: str, policy_path: Path) -> None:
        self.run("policy", "set", sandbox, "--policy", str(policy_path), "--wait", timeout=180)

    def delete_sandbox(self, sandbox: str) -> None:
        self.run("sandbox", "delete", sandbox, check=False, timeout=180)

    def logs(self, sandbox: str, lines: int = 5000) -> list[str]:
        proc = self.run("logs", sandbox, "--source", "sandbox", "-n", str(lines), check=False, timeout=60)
        return proc.stdout.splitlines()

    # ---- prover --------------------------------------------------------------------------------

    def prove(self, candidate: Path, boundary: Path) -> dict[str, Any]:
        proc = subprocess.run(
            [self.prover, "check", "--boundary", str(boundary), "-o", "json", str(candidate)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        verdict = {0: "within_boundary", 1: "exceeds_boundary"}.get(proc.returncode, "error")
        try:
            detail = json.loads(proc.stdout) if proc.stdout.strip() else {}
        except json.JSONDecodeError:
            detail = {"text": proc.stdout.strip()[:2000]}
        return {"verdict": verdict, "exit_code": proc.returncode, "detail": detail, "stderr": proc.stderr.strip()[:500]}


# ---- OCSF log lines ----------------------------------------------------------------------------

_NET = re.compile(
    r"^\[(?P<t>[\d.]+)\].*?NET:(?P<op>[A-Z]+) \[(?P<sev>[A-Z]+)\] (?P<verdict>ALLOWED|DENIED) (?P<bin>\S+?)(?:\(\d+\))? -> (?P<host>[^:\s]+):(?P<port>\d+)(?P<rest>.*)$"
)
_HTTP = re.compile(
    r"^\[(?P<t>[\d.]+)\].*?HTTP:(?P<op>[A-Z]+) \[(?P<sev>[A-Z]+)\] (?P<verdict>ALLOWED|DENIED) (?P<method>[A-Z]+) (?P<url>\S+)(?P<rest>.*)$"
)
_TAG = re.compile(r"\[(policy|reason):([^\]\s]+)")


def parse_ocsf(lines: list[str], since: float = 0.0) -> list[dict[str, Any]]:
    """Turn OpenShell's OCSF shorthand lines into events. Only network and HTTP decisions are kept."""
    events = []
    for line in lines:
        m = _HTTP.match(line) or _NET.match(line)
        if not m:
            continue
        t = float(m.group("t"))
        if t < since:
            continue
        tags = dict(_TAG.findall(m.group("rest")))
        ev: dict[str, Any] = {"t": t, "verdict": m.group("verdict"), "policy": tags.get("policy", "-"), "reason": tags.get("reason", "")}
        if "url" in m.groupdict() and m.groupdict().get("url"):
            url = m.group("url")
            hostport = re.sub(r"^https?://", "", url).split("/", 1)
            host, _, port = hostport[0].partition(":")
            ev.update(kind="http", method=m.group("method"), host=host, port=int(port or 80), path="/" + (hostport[1] if len(hostport) > 1 else ""))
        else:
            ev.update(kind="net", binary=m.group("bin"), host=m.group("host"), port=int(m.group("port")))
        ev["line"] = line.strip()
        events.append(ev)
    return events
