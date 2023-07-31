PYTHON ?= python3
PIP ?= $(PYTHON) -m pip
VENV ?= .venv
PIP_CACHE_DIR ?= .cache/pip
LOCKFILE ?= examples/npm-app/package-lock.json
HISTORY_DB ?= .cache/history.db

.PHONY: install test lint format typecheck run scan history clean

install:
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/python -m pip install --upgrade pip
	PIP_CACHE_DIR=$(PIP_CACHE_DIR) $(VENV)/bin/python -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest -q

lint:
	$(PYTHON) -m ruff check .

format:
	$(PYTHON) -m ruff check --fix .
	$(PYTHON) -m ruff format .

typecheck:
	$(PYTHON) -m compileall -q lockfile_guard scripts

run:
	$(PYTHON) -m lockfile_guard scan --lockfile $(LOCKFILE) --no-vulns

scan:
	$(PYTHON) -m lockfile_guard scan

history:
	$(PYTHON) -m lockfile_guard history --db $(HISTORY_DB) --limit 5

clean:
	rm -rf .pytest_cache .ruff_cache .cache dist build *.egg-info
	find . -name "__pycache__" -type d -prune -exec rm -rf {} +
