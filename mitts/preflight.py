"""Plain one-line messages, instead of tracebacks, when something a command needs is missing."""

from __future__ import annotations

import shutil

from mitts.paths import Paths

# What each tool is for, in the words a person installing Mitts needs.
TOOLS = {
    "docker": "Docker 28+ (OpenShell's Docker driver runs the sandboxes)",
    "openshell": "NVIDIA OpenShell 0.1.12 with its gateway running (Docker driver)",
    "openshell-prover": "openshell-prover, which ships with NVIDIA OpenShell 0.1.12",
    "openclaw": "OpenClaw 2026.12.13 with `openclaw plugins install @openclaw/openshell-sandbox`",
}

# The tools each command calls, directly or through OpenClaw.
NEEDS = {
    "up": ("docker", "openshell", "openshell-prover", "openclaw"),
    "status": ("openshell",),
    "run": ("openshell", "openclaw"),
    "eval": ("openshell", "openclaw"),
    "drift": ("openshell", "openclaw"),
    "probe": ("openshell",),
    "schedule": ("openclaw",),
}

# Commands that only make sense once `mitts up` has built and pinned the sandboxes.
AFTER_UP = {"status", "run", "eval", "drift", "probe"}


class PreflightError(SystemExit):
    """Raised with the message to print; SystemExit so the CLI exits 1 without a traceback."""

    def __init__(self, message: str):
        super().__init__(f"mitts: {message}")


def check(command: str, paths: Paths, which=shutil.which) -> None:
    for tool in NEEDS.get(command, ()):
        if which(tool) is None:
            raise PreflightError(f"`mitts {command}` needs {TOOLS[tool]}, but `{tool}` is not on PATH.")
    if command in AFTER_UP:
        missing = [p.name for p in (paths.home / "state.json", paths.registry) if not p.exists()]
        if missing:
            raise PreflightError(f"`mitts {command}` needs the sandboxes built and pinned: run `mitts up` first (no {', '.join(missing)} in {paths.home}).")
