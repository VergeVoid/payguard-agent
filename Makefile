PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
RUFF ?= .venv/bin/ruff
MYPY ?= .venv/bin/mypy

.PHONY: install lint typecheck test eval check run mcp docker

install:
	python3 -m venv .venv
	.venv/bin/pip install -e ".[dev]"

lint:
	$(RUFF) check src tests

typecheck:
	$(MYPY) src --ignore-missing-imports

test:
	$(PYTEST) -v

eval:
	.venv/bin/payguard-eval

check: lint typecheck test eval

run:
	.venv/bin/payguard-api

mcp:
	.venv/bin/payguard-mcp

docker:
	docker compose up --build
