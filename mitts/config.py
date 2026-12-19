"""Load the household file (billers.yaml) and the mock world's extra sites."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")


@dataclass(frozen=True)
class Site:
    id: str
    name: str
    port: int
    host: str = "host.openshell.internal"
    secret_env: str = ""
    account: str = ""
    cap: float = 0.0

    @property
    def secret(self) -> str:
        return os.environ.get(self.secret_env, "") if self.secret_env else ""

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"


@dataclass(frozen=True)
class Household:
    person: str
    trusted_contact: str
    mail: Site
    billers: tuple[Site, ...]
    others: tuple[Site, ...] = field(default_factory=tuple)

    def biller(self, biller_id: str) -> Site:
        for b in self.billers:
            if b.id == biller_id:
                return b
        raise KeyError(biller_id)

    def secret_values(self) -> dict[str, str]:
        out = {self.mail.secret_env: self.mail.secret}
        for b in self.billers:
            out[b.secret_env] = b.secret
        return {k: v for k, v in out.items() if v}


class ConfigError(ValueError):
    pass


def _site(d: dict, kind: str) -> Site:
    for key in ("id", "name", "port"):
        if key not in d:
            raise ConfigError(f"{kind} entry is missing '{key}': {d}")
    if not ID_RE.match(str(d["id"])):
        raise ConfigError(f"{kind} id '{d['id']}' must be lowercase letters, digits or _ (2-32 chars)")
    port = int(d["port"])
    if not 1024 <= port <= 65535:
        raise ConfigError(f"{kind} '{d['id']}' port {port} is out of range")
    secret_env = str(d.get("secret_env", ""))
    if kind != "other" and not re.match(r"^[A-Z][A-Z0-9_]{2,63}$", secret_env):
        raise ConfigError(f"{kind} '{d['id']}' needs secret_env, an UPPER_CASE environment variable name")
    cap = float(d.get("cap", 0) or 0)
    if kind == "biller" and cap <= 0:
        raise ConfigError(f"biller '{d['id']}' needs a positive cap")
    return Site(
        id=str(d["id"]),
        name=str(d["name"]),
        port=port,
        host=str(d.get("host", "host.openshell.internal")),
        secret_env=secret_env,
        account=str(d.get("account", "")),
        cap=cap,
    )


def load_household(path: str | Path, sites_path: str | Path | None = None) -> Household:
    path = Path(path)
    data = yaml.safe_load(path.read_text()) or {}
    hh = data.get("household") or {}
    mail = _site(data.get("mailbox") or {}, "mailbox")
    billers = tuple(_site(b, "biller") for b in data.get("billers") or [])
    if not billers:
        raise ConfigError("billers.yaml lists no billers")
    others: tuple[Site, ...] = ()
    if sites_path is None:
        default = path.parent / "mockworld" / "sites.yaml"
        sites_path = default if default.exists() else None
    if sites_path:
        sdata = yaml.safe_load(Path(sites_path).read_text()) or {}
        others = tuple(_site(o, "other") for o in sdata.get("others") or [])
    ids = [mail.id] + [b.id for b in billers] + [o.id for o in others]
    if len(ids) != len(set(ids)):
        raise ConfigError("ids must be unique across mailbox, billers and mock sites")
    ports = [mail.port] + [b.port for b in billers] + [o.port for o in others]
    if len(ports) != len(set(ports)):
        raise ConfigError("ports must be unique across mailbox, billers and mock sites")
    return Household(
        person=str(hh.get("person", "the account holder")),
        trusted_contact=str(hh.get("trusted_contact", "the trusted contact")),
        mail=mail,
        billers=billers,
        others=others,
    )
