.PHONY: setup up test-unit test-fixtures test-contract test-integration canary test-e2e test-security test-chaos scan-forbidden lint a11y sbom security-scans gate

PYTHON ?= .venv/Scripts/python.exe
NPM ?= npm.cmd

setup:
	$(PYTHON) -m pip install ruff==0.17.6 mypy==2.4.1 pytest==9.2.0 pytest-cov==7.1.0
	cd apps/web && $(NPM) install

up:
	docker compose -f infra/docker-compose.yml up -d

lint:
	$(PYTHON) -m ruff check services packages tools tests
	$(PYTHON) -m mypy --strict services packages tools
	cd apps/web && $(NPM) run typecheck && $(NPM) run lint && $(NPM) run format:check

scan-forbidden:
	$(PYTHON) tools/scan_forbidden.py .
	$(PYTHON) tools/copy_linter.py .

test-unit:
	$(PYTHON) -m pytest tests/zero_fallback tests/unit

test-fixtures:
	@echo "M5+: rule fixture suite"

test-contract:
	@echo "M2+: OpenAPI contract diff check"

test-integration:
	@echo "M1+: integration tests (requires Docker)"

canary:
	@echo "M5+: canary suite"

test-e2e:
	@echo "M11+: Playwright E2E suite"

test-security:
	@echo "M1+: security suite"

test-chaos:
	@echo "M4+: chaos suite"

a11y:
	@echo "M11+: axe & contrast checks"

sbom:
	@echo "M13+: SBOM & licence audit"

security-scans:
	$(PYTHON) tools/security_scans.py

gate: scan-forbidden lint test-unit test-fixtures test-contract test-integration canary test-security test-chaos test-e2e a11y sbom
