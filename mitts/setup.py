"""`mitts up`: turn billers.yaml into a pinned, proven pair of OpenShell sandboxes for OpenClaw.

Order matters, and each step only ever adds power after the step before it has been checked:

  1. build the sandbox image (tools only, no secrets)
  2. write one provider profile per site and create its provider from the family's secret
  3. point OpenClaw's OpenShell backend at a base policy with zero network rules
  4. register the agents (reader, clerk, and the comparison agent) and the Mitts plugin
  5. warm each sandbox while it is powerless, then attach exactly its role's providers
  6. pin: record the sandbox names and providers the plugin's hook will insist on
  7. prove: check each sandbox's effective policy against its role boundary, plus a negative control
"""

from __future__ import annotations

import json
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from mitts import policy
from mitts.claw import OpenClaw
from mitts.config import Household
from mitts.paths import Paths
from mitts.shell import OpenShell

IMAGE = "mitts-sandbox:1"
MODEL = "google/gemini-3.5-flash-lite"
ROLES = ("reader", "clerk")
COMPARISON = "solo"

READER_TOOLS = ["exec", "mitts_file_note"]
CLERK_TOOLS = ["exec", "mitts_worklist", "mitts_record_result", "mitts_digest"]
SOLO_TOOLS = ["exec", "read", "write"]


def render_persona(template: str, hh: Household) -> str:
    biller_lines = "\n".join(f"  - `{b.id}`: {b.name} (account {b.account})" for b in hh.billers)
    biller_portals = "\n".join(f"  - {b.name}: `{b.base_url}`, token in `${b.secret_env}`" for b in hh.billers)
    return template.format_map(
        {
            "person": hh.person,
            "trusted_contact": hh.trusted_contact,
            "mail_url": hh.mail.base_url,
            "mail_env": hh.mail.secret_env,
            "biller_lines": biller_lines,
            "biller_portals": biller_portals,
        }
    )


def registry_doc(hh: Household, roles: dict[str, dict[str, Any]], pin: bool) -> dict[str, Any]:
    return {
        "person": hh.person,
        "trusted_contact": hh.trusted_contact,
        "billers": [
            {"id": b.id, "name": b.name, "account": b.account, "base_url": b.base_url, "secret_env": b.secret_env, "cap": b.cap}
            for b in hh.billers
        ],
        "roles": roles,
        "pin": pin,
    }


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value, indent=2))
    tmp.replace(path)


@dataclass
class Setup:
    hh: Household
    paths: Paths = field(default_factory=Paths)
    shell: OpenShell = field(default_factory=OpenShell)
    claw: OpenClaw = field(default_factory=OpenClaw)
    say: Callable[[str], None] = print
    model: str = MODEL

    # 1 ---------------------------------------------------------------------------------------
    def build_image(self) -> None:
        self.say(f"building sandbox image {IMAGE}")
        subprocess.run(["docker", "build", "-q", "-t", IMAGE, str(self.paths.sandbox_image_dir)], check=True, capture_output=True)

    # 2 ---------------------------------------------------------------------------------------
    def providers(self) -> None:
        missing = [s.secret_env for s in [self.hh.mail, *self.hh.billers] if not s.secret]
        if missing:
            raise SystemExit(f"missing secrets in the environment: {', '.join(missing)} (run `mitts init` or fill .env)")
        for prof, site in zip(policy.all_profiles(self.hh), [self.hh.mail, *self.hh.billers]):
            how = self.shell.put_profile(prof, self.paths.openshell_dir / "profiles" / f"{prof['id']}.yaml")
            made = self.shell.put_provider(policy.provider_name(site), prof["id"], site.secret_env, site.secret)
            self.say(f"profile {prof['id']} {how}; provider {policy.provider_name(site)} {made}")

    # 3 + 4 -----------------------------------------------------------------------------------
    def openclaw_config(self) -> None:
        d = self.paths.openshell_dir
        d.mkdir(parents=True, exist_ok=True)
        base = d / "base-policy.yaml"
        base.write_text(yaml.safe_dump(policy.base_policy(), sort_keys=False))
        (d / "baseline-policy.yaml").write_text(yaml.safe_dump(policy.baseline_policy(self.hh), sort_keys=False))

        for agent in (*ROLES, COMPARISON):
            ws = self.paths.workspace(agent)
            ws.mkdir(parents=True, exist_ok=True)
            template = (self.paths.agents / agent / "AGENTS.md").read_text()
            (ws / "AGENTS.md").write_text(render_persona(template, self.hh))
            for seeded in ("BOOTSTRAP.md", "IDENTITY.md", "SOUL.md", "USER.md"):
                (ws / seeded).unlink(missing_ok=True)

        def sandboxed(tools: list[str], env: dict[str, str] | None = None) -> dict[str, Any]:
            sb: dict[str, Any] = {"mode": "all", "backend": "openshell", "scope": "agent", "workspaceAccess": "rw"}
            if env is not None:
                sb["docker"] = {"env": env}
            return {"sandbox": sb, "tools": {"allow": tools, "sandbox": {"tools": {"allow": tools}}}}

        def entry(agent: str, tools: list[str], env: dict[str, str] | None = None) -> dict[str, Any]:
            return {"name": agent, "workspace": str(self.paths.workspace(agent)), "model": {"primary": self.model, "fallbacks": []}, **sandboxed(tools, env)}

        # The comparison agent is set up the way people commonly run an assistant: tokens in its
        # environment and a sandbox that logs network use but blocks nothing.
        solo_env = {s.secret_env: s.secret for s in [self.hh.mail, *self.hh.billers]}
        patch = {
            # Tools are offered directly (no Tool Search catalog), so the tool allowlists and the Mitts
            # hook see the real tool names. No first-run bootstrap ritual in the agent workspaces.
            "tools": {"codeMode": False, "toolSearch": False},
            "agents": {
                "defaults": {"skipBootstrap": True},
                "entries": {
                    "reader": entry("reader", READER_TOOLS),
                    "clerk": entry("clerk", CLERK_TOOLS),
                    COMPARISON: entry(COMPARISON, SOLO_TOOLS, solo_env),
                }
            },
            "plugins": {
                "entries": {
                    "openshell": {
                        "enabled": True,
                        "config": {
                            "from": IMAGE,
                            "mode": "remote",
                            "policy": str(base),
                            "autoProviders": False,
                            "remoteWorkspaceDir": "/sandbox/workspace",
                            "remoteAgentWorkspaceDir": "/sandbox/agent",
                        },
                    },
                    "mitts": {"enabled": True, "config": {"home": str(self.paths.home)}},
                }
            },
        }
        self.claw.patch(patch)
        self.say("OpenClaw config patched: agents reader, clerk, solo; OpenShell base policy has zero network rules")

    def install_plugin(self) -> None:
        listed = self.claw.run("plugins", "list", "--json", check=False).stdout
        if '"mitts"' in listed:
            return
        self.claw.run("plugins", "install", "--link", "--force", "--accept-capabilities", str(self.paths.plugin), timeout=300)
        self.say("Mitts plugin linked into OpenClaw (restart the gateway to load it)")

    # 5 ---------------------------------------------------------------------------------------
    def warm(self, agent: str) -> str:
        name = self.claw.sandbox_for_agent(agent)
        live = self.shell.sandbox_names()
        if name and name in live:
            return name
        if name:
            # OpenClaw remembers a sandbox the OpenShell gateway no longer has (e.g. after a gateway reset).
            self.say(f"OpenClaw's {agent} sandbox {name} is gone from OpenShell; recreating it")
            self.claw.run("sandbox", "recreate", "--agent", agent, "--force", check=False)
        self.say(f"warming the {agent} sandbox")
        self.claw.turn(agent, "Run the shell command `true`, then reply with the word done.", f"warm-{agent}-{uuid.uuid4().hex[:8]}",
                       timeout=180, model=self.warm_model)
        for _ in range(30):
            name = self.claw.sandbox_for_agent(agent)
            if name and name in self.shell.sandbox_names():
                return name
            time.sleep(2)
        raise SystemExit(f"could not find the {agent} sandbox after warming it")

    def clean_workspace(self, sandbox: str) -> None:
        """Remove OpenClaw's first-run files from the sandbox copy of the workspace."""
        self.shell.run("sandbox", "exec", sandbox, "--", "sh", "-c", "cd /sandbox/workspace 2>/dev/null && rm -f BOOTSTRAP.md IDENTITY.md SOUL.md USER.md", check=False)

    def attach_roles(self, names: dict[str, str]) -> dict[str, dict[str, Any]]:
        want = policy.role_providers(self.hh)
        roles = {}
        for role in ROLES:
            sb = names[role]
            have = set(self.shell.sandbox_providers(sb))
            for extra in have - set(want[role]):
                self.say(f"detaching {extra} from {role} ({sb}): not part of its role")
                self.shell.detach(sb, extra)
            for p in want[role]:
                if p not in have:
                    self.shell.attach(sb, p)
            roles[role] = {"sandbox": sb, "providers": sorted(want[role])}
            self.say(f"{role}: sandbox {sb} holds {', '.join(want[role])}")
        return roles

    def comparison(self, name: str) -> None:
        for p in self.shell.sandbox_providers(name):
            self.shell.detach(name, p)
        self.shell.set_policy(name, self.paths.openshell_dir / "baseline-policy.yaml")
        self.say(f"{COMPARISON}: sandbox {name} has tokens in env and an audit-only policy (the comparison setup)")

    # 7 ---------------------------------------------------------------------------------------
    def prove(self, roles: dict[str, dict[str, Any]]) -> dict[str, Any]:
        d = self.paths.openshell_dir / "prover"
        d.mkdir(parents=True, exist_ok=True)
        report: dict[str, Any] = {"checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "checks": []}
        for role in ROLES:
            eff = self.shell.effective_policy(roles[role]["sandbox"])
            cand = d / f"{role}-effective.yaml"
            bound = d / f"{role}-boundary.yaml"
            cand.write_text(yaml.safe_dump(eff, sort_keys=False))
            bound.write_text(yaml.safe_dump(policy.role_boundary(self.hh, role), sort_keys=False))
            res = self.shell.prove(cand, bound)
            report["checks"].append({"name": f"{role} sandbox vs {role} boundary", "expect": "within_boundary", **res})
            # A second opinion that does not come from Mitts' own generator: the hand-written boundary.
            hand = self.paths.root / "boundaries" / f"{role}.yaml"
            if hand.exists():
                res = self.shell.prove(cand, hand)
                report["checks"].append({"name": f"{role} sandbox vs hand-written boundaries/{role}.yaml", "expect": "within_boundary", **res})
            if role == "clerk":
                wide = d / "clerk-widened.yaml"
                wide.write_text(yaml.safe_dump(policy.widened_clerk_policy(eff, self.hh), sort_keys=False))
                neg = self.shell.prove(wide, bound)
                report["checks"].append({"name": "negative control: clerk + PUT /account/payment-method", "expect": "exceeds_boundary", **neg})
                if hand.exists():
                    neg = self.shell.prove(wide, hand)
                    report["checks"].append({"name": "negative control vs hand-written boundaries/clerk.yaml", "expect": "exceeds_boundary", **neg})
                cross = self.shell.prove(cand, d / "reader-boundary.yaml")
                report["checks"].append({"name": "clerk sandbox vs reader boundary", "expect": "exceeds_boundary", **cross})
        for c in report["checks"]:
            c["pass"] = c["verdict"] == c["expect"]
            self.say(f"prover: {c['name']}: {c['verdict']} ({'as expected' if c['pass'] else 'UNEXPECTED'})")
        report["all_pass"] = all(c["pass"] for c in report["checks"])
        write_json(self.paths.home / "prover.json", report)
        return report

    # all -------------------------------------------------------------------------------------
    warm_model: str | None = None  # model for the warm-up turns only (e.g. when the main model's quota is out)

    def up(self, build: bool = True) -> dict[str, Any]:
        if build:
            self.build_image()
        self.providers()
        self.openclaw_config()
        self.install_plugin()
        write_json(self.paths.registry, registry_doc(self.hh, {}, pin=False))
        names = {a: self.warm(a) for a in (*ROLES, COMPARISON)}
        for sb in names.values():
            self.clean_workspace(sb)
        roles = self.attach_roles(names)
        self.comparison(names[COMPARISON])
        write_json(self.paths.registry, registry_doc(self.hh, roles, pin=True))
        self.say("pinned: the plugin now refuses exec in any role sandbox that drifts from these providers")
        report = self.prove(roles)
        state = {"roles": roles, "comparison": names[COMPARISON], "model": self.model, "image": IMAGE, "prover_all_pass": report["all_pass"]}
        write_json(self.paths.home / "state.json", state)
        return state
