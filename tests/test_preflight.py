"""A missing tool, or a command run before `mitts up`, ends in one plain line, not a traceback."""

from __future__ import annotations

import json

import pytest

from mitts import cli
from mitts.paths import Paths
from mitts.preflight import NEEDS, PreflightError, check


@pytest.fixture
def paths(tmp_path, monkeypatch):
    monkeypatch.setenv("MITTS_HOME", str(tmp_path / ".mitts"))
    return Paths()


def everything(tool):
    return f"/usr/bin/{tool}"


def without(*missing):
    return lambda tool: None if tool in missing else f"/usr/bin/{tool}"


def built(paths):
    paths.home.mkdir(parents=True, exist_ok=True)
    (paths.home / "state.json").write_text("{}")
    paths.registry.write_text(json.dumps({"roles": {}, "pin": True}))


@pytest.mark.parametrize("tool", ["docker", "openshell", "openshell-prover", "openclaw"])
def test_up_names_the_missing_tool(paths, tool):
    with pytest.raises(PreflightError) as e:
        check("up", paths, which=without(tool))
    msg = str(e.value)
    assert msg.startswith("mitts: `mitts up` needs ") and f"`{tool}` is not on PATH" in msg
    assert "\n" not in msg


@pytest.mark.parametrize("command", ["status", "run", "eval", "drift", "probe"])
def test_commands_before_up_say_run_mitts_up(paths, command):
    with pytest.raises(PreflightError) as e:
        check(command, paths, which=everything)
    assert "run `mitts up` first" in str(e.value)


@pytest.mark.parametrize("command", sorted(NEEDS))
def test_passes_when_tools_are_there_and_up_has_run(paths, command):
    built(paths)
    check(command, paths, which=everything)


@pytest.mark.parametrize("command", ["init", "world", "report", "new-sweep"])
def test_local_commands_need_nothing(paths, command):
    check(command, paths, which=lambda tool: None)


def test_cli_exits_with_one_line_and_no_traceback(paths, monkeypatch, capsys):
    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(SystemExit) as e:
        cli.main(["probe", "--single"])
    assert e.value.code == "mitts: `mitts probe` needs NVIDIA OpenShell 0.1.12 with its gateway running (Docker driver), but `openshell` is not on PATH."
