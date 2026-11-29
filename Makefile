PYTHON ?= python3

.PHONY: install test lint build
install:
	$(PYTHON) -m pip install -r requirements-dev.txt -e .
test:
	$(PYTHON) -m pytest
lint:
	$(PYTHON) -m ruff check .
build:
	$(PYTHON) -m build
