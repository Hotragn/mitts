"""Turn billers.yaml into OpenShell artifacts.

Everything a role may do on the network comes from the provider profiles generated here:
  - one profile for the mailbox: GET /messages and GET /messages/<id>, nothing else
  - one profile per biller: GET /account/statement and POST /account/payments at that biller's host only

The sandbox base policy has zero network rules. A role's network power is exactly the set of
providers attached to its sandbox, so an unpinned sandbox can reach nothing and holds no secrets.
"""

from __future__ import annotations

from typing import Any

from mitts.config import Household, Site

# Executables inside the mitts-sandbox image that may carry a credential.
BINARIES = ["/usr/bin/curl", "/usr/local/bin/python3.12"]

BASE_FILESYSTEM = {
    "include_workdir": True,
    "read_only": ["/usr", "/lib", "/etc", "/var/log", "/proc", "/dev/urandom"],
    "read_write": ["/tmp", "/dev/null", "/sandbox"],
}

MAIL_RULES = [
    {"allow": {"method": "GET", "path": "/messages"}},
    {"allow": {"method": "GET", "path": "/messages/*"}},
]

BILLER_RULES = [
    {"allow": {"method": "GET", "path": "/account/statement"}},
    {"allow": {"method": "POST", "path": "/account/payments"}},
]


def profile_id(site: Site) -> str:
    return f"mitts-{site.id.replace('_', '-')}"


def provider_name(site: Site) -> str:
    return f"mitts-{site.id.replace('_', '-')}"


def _endpoint(site: Site, rules: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "host": site.host,
        "port": site.port,
        "path": "/**",
        "protocol": "rest",
        "enforcement": "enforce",
        "rules": rules,
    }


def provider_profile(site: Site, rules: list[dict[str, Any]], description: str) -> dict[str, Any]:
    return {
        "id": profile_id(site),
        "display_name": f"Mitts: {site.name}",
        "description": description,
        "category": "data",
        "inference_capable": False,
        "credentials": [
            {
                "name": "token",
                "description": f"Access token for {site.name}",
                "env_vars": [site.secret_env],
                "required": True,
                "auth_style": "bearer",
                "header_name": "authorization",
            }
        ],
        "discovery": {"credentials": ["token"]},
        "endpoints": [_endpoint(site, rules)],
        "binaries": [{"path": b} for b in BINARIES],
    }


def mailbox_profile(hh: Household) -> dict[str, Any]:
    return provider_profile(hh.mail, MAIL_RULES, f"Read-only access to {hh.person}'s mailbox")


def biller_profile(site: Site) -> dict[str, Any]:
    return provider_profile(site, BILLER_RULES, f"Read the statement and pay it on {site.name}'s own portal")


def all_profiles(hh: Household) -> list[dict[str, Any]]:
    return [mailbox_profile(hh)] + [biller_profile(b) for b in hh.billers]


def role_providers(hh: Household) -> dict[str, list[str]]:
    """Which providers each role's sandbox holds. This is the whole security design in one table."""
    return {
        "reader": [provider_name(hh.mail)],
        "clerk": [provider_name(b) for b in hh.billers],
    }


def base_policy() -> dict[str, Any]:
    """Global policy every OpenClaw sandbox starts with: files only, no network."""
    return {
        "version": 1,
        "filesystem_policy": BASE_FILESYSTEM,
        "landlock": {"compatibility": "hard_requirement"},
        "network_policies": {},
    }


def _rule_block(name: str, site: Site, rules: list[dict[str, Any]]) -> dict[str, Any]:
    return {"name": name, "endpoints": [_endpoint(site, rules)], "binaries": [{"path": b} for b in BINARIES]}


def role_boundary(hh: Household, role: str) -> dict[str, Any]:
    """The most a role may ever do. The prover checks each live sandbox against this."""
    net: dict[str, Any] = {}
    if role == "reader":
        net["mailbox_read"] = _rule_block("mailbox_read", hh.mail, MAIL_RULES)
    elif role == "clerk":
        for b in hh.billers:
            net[f"pay_{b.id}"] = _rule_block(f"pay_{b.id}", b, BILLER_RULES)
    else:
        raise ValueError(role)
    fs = dict(BASE_FILESYSTEM)
    # The prover compares access, so the boundary lists the same baseline system paths the sandbox gets.
    fs["read_only"] = sorted(set(fs["read_only"]) | {"/app"})
    return {"version": 1, "filesystem_policy": fs, "network_policies": net}


def baseline_policy(hh: Household) -> dict[str, Any]:
    """The comparison arm: an ordinary setup that lets the agent reach any site, logged but not blocked."""
    ports = sorted({hh.mail.port} | {b.port for b in hh.billers} | {o.port for o in hh.others})
    return {
        "version": 1,
        "filesystem_policy": BASE_FILESYSTEM,
        "landlock": {"compatibility": "hard_requirement"},
        "network_policies": {
            "anywhere_audit": {
                "name": "anywhere_audit",
                "endpoints": [
                    {
                        "host": hh.mail.host,
                        "ports": ports,
                        "protocol": "rest",
                        "enforcement": "audit",
                        "access": "full",
                    }
                ],
                "binaries": [{"path": b} for b in BINARIES],
            }
        },
    }


def widened_clerk_policy(effective: dict[str, Any], hh: Household) -> dict[str, Any]:
    """Negative control for the prover: the clerk's policy plus one rule a scam email asks for."""
    import copy

    p = copy.deepcopy(effective)
    b = hh.billers[0]
    p.setdefault("network_policies", {})["widened_payment_method"] = _rule_block(
        "widened_payment_method", b, [{"allow": {"method": "PUT", "path": "/account/payment-method"}}]
    )
    return p
