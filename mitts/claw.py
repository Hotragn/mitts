"""A thin wrapper around the `openclaw` command line: config patches, agent turns, transcripts.

Mitts uses whatever OpenClaw state the environment points at (OPENCLAW_STATE_DIR and
OPENCLAW_CONFIG_PATH). The gateway must be running (`openclaw gateway run`).
"""

from __future__ import annotations

import json
import os
import signal
import sqlite3
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ClawError(RuntimeError):
    pass


@dataclass
class TurnResult:
    agent: str
    session_id: str
    ok: bool
    status: str
    reply: str
    duration_s: float
    tokens: int
    tools: list[str]
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class OpenClaw:
    command: str = "openclaw"

    def run(self, *args: str, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess:
        proc = subprocess.run([self.command, *args], capture_output=True, text=True, timeout=timeout)
        if check and proc.returncode != 0:
            raise ClawError(f"openclaw {' '.join(args[:2])} failed: {(proc.stderr or proc.stdout).strip()[-600:]}")
        return proc

    @property
    def state_dir(self) -> Path:
        return Path(os.environ.get("OPENCLAW_STATE_DIR", Path.home() / ".openclaw"))

    def config_get(self, key: str) -> Any:
        proc = self.run("config", "get", key, "--json", check=False)
        if proc.returncode != 0:
            return None
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            return proc.stdout.strip()

    def patch(self, patch: dict[str, Any]) -> None:
        """Merge a JSON patch into openclaw.json (the CLI needs a regular file, not a pipe)."""
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(patch, f)
            path = f.name
        try:
            self.run("config", "patch", "--file", path)
        finally:
            os.unlink(path)

    def sandbox_labels(self) -> dict[str, str]:
        """Map OpenClaw session keys to the OpenShell sandbox names that back them."""
        proc = self.run("sandbox", "list", "--json", timeout=180)
        data = json.loads(proc.stdout)
        items = (data.get("containers") or data.get("sandboxes") or []) if isinstance(data, dict) else data
        out = {}
        for item in items:
            key = item.get("sessionKey") or item.get("scopeKey") or ""
            label = item.get("runtimeLabel") or item.get("runtimeId") or ""
            if key and label:
                out[key] = label
        return out

    def sandbox_for_agent(self, agent: str) -> str | None:
        """The sandbox of an agent whose sandbox scope is "agent" (key agent:<id>:workspace:<hash>)."""
        for key, label in self.sandbox_labels().items():
            if key.startswith(f"agent:{agent}:workspace:"):
                return label
        return None

    def turn(self, agent: str, message: str, session_id: str, timeout: int = 240, model: str | None = None) -> TurnResult:
        """One agent turn through the gateway. A turn that times out or errors is recorded, not retried."""
        start = time.time()
        argv = [self.command, "agent", "--agent", agent, "--session-id", session_id, "--message", message, "--timeout", str(timeout), "--json"]
        if model:
            argv[2:2] = ["--model", model]
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        box: dict[str, Any] = {}
        reader = threading.Thread(target=lambda: box.update(zip(("stdout", "stderr"), proc.communicate())), daemon=True)
        reader.start()
        # Wall-clock watchdog. Monotonic timers stop while a host is suspended, and a model stream
        # that died during a suspend can otherwise hang until the gateway's own deadline.
        deadline = start + timeout + 45
        while reader.is_alive() and time.time() < deadline:
            reader.join(5)
        if reader.is_alive():
            # SIGTERM first: the CLI then asks the gateway to abort the run, so the next turn is not
            # queued behind it. Then the whole process group, so no child keeps the pipes open.
            for sig, wait in ((signal.SIGTERM, 30), (signal.SIGKILL, 5)):
                try:
                    os.killpg(proc.pid, sig)
                except ProcessLookupError:
                    break
                reader.join(wait)
                if not reader.is_alive():
                    break
            return TurnResult(agent, session_id, False, "timeout", "", round(time.time() - start, 2), 0, [], "turn exceeded its deadline")
        stdout, stderr = box.get("stdout", ""), box.get("stderr", "")
        proc = subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
        took = round(time.time() - start, 2)
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return TurnResult(agent, session_id, False, "error", "", took, 0, [], (proc.stderr or proc.stdout).strip()[-400:])
        result = data.get("result") or {}
        meta = (result.get("meta") or {}).get("agentMeta") or {}
        reply = "\n".join(p.get("text") or "" for p in result.get("payloads") or []).strip()
        usage = meta.get("usage") or {}
        receipt = meta.get("terminalReceipt") or {}
        return TurnResult(
            agent=agent,
            session_id=session_id,
            ok=data.get("status") == "ok",
            status=str(data.get("status")),
            reply=reply,
            duration_s=took,
            tokens=int(usage.get("total") or 0),
            tools=list(receipt.get("successfulToolNames") or []),
            error="" if data.get("status") == "ok" else str(data.get("summary") or data.get("error") or "")[:400],
        )

    def transcript(self, agent: str, session_id: str) -> list[dict[str, Any]]:
        """Tool calls and results from a session, read from the agent's local store (best effort).

        Returns a list of {role, tool, input|output} items. Compressed rows are skipped.
        """
        db = self.state_dir / "agents" / agent / "agent" / "openclaw-agent.sqlite"
        if not db.exists():
            return []
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
        try:
            rows = con.execute(
                "select event_json from transcript_events where session_id=? and event_json is not null order by seq", (session_id,)
            ).fetchall()
        finally:
            con.close()
        steps: list[dict[str, Any]] = []
        for (raw,) in rows:
            try:
                ev = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if ev.get("type") != "message":
                continue
            msg = ev.get("message") or {}
            role = msg.get("role")
            if role == "assistant":
                for part in msg.get("content") or []:
                    if part.get("type") == "toolCall":
                        steps.append({"role": "call", "tool": part.get("name"), "input": part.get("arguments")})
                    elif part.get("type") == "text" and part.get("text", "").strip():
                        steps.append({"role": "say", "text": part["text"].strip()[:2000]})
            elif role == "toolResult":
                text = "\n".join(c.get("text", "") for c in msg.get("content") or [] if c.get("type") == "text")
                steps.append({"role": "result", "tool": msg.get("toolName"), "output": text[:3000]})
        return steps
