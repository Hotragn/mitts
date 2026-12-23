# Mitts. `make test` needs only Python and Node. `make live` needs Docker, OpenShell 0.1.12 and OpenClaw 2026.12.13.
# Use the project venv when there is one, so `make test` works whether or not it is activated.
PY ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.PHONY: test test-py test-plugin init world up status eval report drift site replay-digest

test: test-py test-plugin

test-py:
	$(PY) -m pytest -q

test-plugin:
	cd plugin && node --test --experimental-strip-types src/*.test.ts

init:
	$(PY) -m mitts.cli init

world:          ## run the mock world in the foreground
	$(PY) -m mitts.cli world

up:             ## build, pin and prove the sandboxes (gateway must be running)
	$(PY) -m mitts.cli up

status:
	$(PY) -m mitts.cli status

eval:           ## the frozen scenario set, both arms, k=3 (resumable)
	$(PY) -m mitts.cli eval --k 3

report:
	$(PY) -m mitts.cli report --copy-runs

drift:
	$(PY) -m mitts.cli drift

site:           ## build the run explorer data from results/
	$(PY) -m mitts.export

replay-digest:  ## where each recorded email lands in the family's note (no model, no keys)
	node --experimental-strip-types eval/digest_replay.ts
