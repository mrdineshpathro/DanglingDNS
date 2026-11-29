# Contributing

Use Python 3.9+, create a virtual environment, then run `python -m pip install -r requirements-dev.txt -e .` and `python -m pytest`. For optional linting run `python -m pip install ruff` and `ruff check .`. Tests must not contact external services. Include negative tests for fingerprint changes and source references for any real provider rules; never present illustrative data as a real signature. Respect authorization and safety boundaries, avoid secrets in fixtures, and describe limitations in documentation.

## Dependency review checklist

Before adding or updating a dependency, maintainers should check: necessity and a standard-library alternative; supported Python/Kali compatibility; active maintenance and release history; license compatibility; transitive dependencies and size; known vulnerabilities and advisories; network, credential, and filesystem behavior; reproducible build/pinning strategy where appropriate; and tests for failure and offline modes. Document the decision and update requirements, packaging metadata, and CI.

## Versioned development environment and builds

Create a clean Python 3.9+ virtual environment and install the pinned development tools and constraints:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -c constraints-dev.txt setuptools wheel build ruff
python -m pip install --no-build-isolation -c constraints-dev.txt -r requirements-dev.txt -e .
python -m pytest
ruff check .
python -m build --no-isolation
# Install the resulting wheel in a separate clean environment and check danglingdns --version.
```

The constraints pin direct development tools and their expected transitive dependencies; interpreter, pip, platform artifacts and package indexes remain external inputs, and the constraints do not contain hashes. This is repeatable version selection, **not a bit-for-bit or fully supply-chain-reproducible build**. CI installs the package in a clean runner and verifies the entry point before running tests; the CI build uses pip's normal isolated build environment.

## Provider evidence and stale reports

Treat stale fingerprint reports as unverified. Open or update an issue without publishing sensitive target details, identify the exact rule ID and review date, check the provider's current documentation or independently authorized observations, and disable uncertain rules until reviewed. Before accepting a provider-specific rule, verify: a stable unique ID; provenance and dated authoritative source; license/attribution for any quoted text; a provider-specific DNS suffix and distinct response evidence where available; AND semantics, HTTP status/header/body boundaries; negative and generic-error-page tests; absence of secrets or destructive actions; conservative confidence; and documented false positives/negatives. Never turn a matching page into a claim of exploitability.
