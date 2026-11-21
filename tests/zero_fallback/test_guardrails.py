"""M0 guardrail tests (rules.md B.2/B.8, PRQ-001).

Proves that introducing MockEngine, bare except, return None in an evaluator,
or banned copy like 'guaranteed approval' fails the guardrail scanners.
"""

from __future__ import annotations

from pathlib import Path

import copy_linter
import scan_forbidden


def test_clean_repo_passes_scan_forbidden() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    assert scan_forbidden.scan_repo(repo_root) == []


def test_clean_repo_passes_copy_linter() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    assert copy_linter.scan_repo(repo_root) == []


def test_sabotage_mock_engine_fails(tmp_path: Path) -> None:
    bad = tmp_path / "services" / "worker" / "src" / "appready_worker" / "engine.py"
    bad.parent.mkdir(parents=True)
    bad.write_text("class MockEngine:\n    pass\n", encoding="utf-8")

    violations = scan_forbidden.scan_repo(tmp_path)
    assert any(v.rule == "NF-1" and "MockEngine" in v.message for v in violations)


def test_sabotage_bare_except_fails(tmp_path: Path) -> None:
    bad = tmp_path / "services" / "api" / "src" / "appready_api" / "handler.py"
    bad.parent.mkdir(parents=True)
    bad.write_text(
        "def f() -> None:\n    try:\n        x = 1\n    except:\n        pass\n",
        encoding="utf-8",
    )

    violations = scan_forbidden.scan_repo(tmp_path)
    assert any(v.rule == "NF-2" and "Bare 'except:'" in v.message for v in violations)


def test_sabotage_evaluator_return_none_fails(tmp_path: Path) -> None:
    bad = tmp_path / "packages" / "rule-engine" / "src" / "appready_rule_engine" / "ev.py"
    bad.parent.mkdir(parents=True)
    bad.write_text("def eval_target() -> None:\n    return None\n", encoding="utf-8")

    violations = scan_forbidden.scan_repo(tmp_path)
    assert any(v.rule == "NF-3" and "return None" in v.message for v in violations)


def test_sabotage_guaranteed_approval_fails(tmp_path: Path) -> None:
    bad = tmp_path / "apps" / "web" / "src" / "banner.tsx"
    bad.parent.mkdir(parents=True)
    bad.write_text('export const msg = "Guaranteed approval in 24h";\n', encoding="utf-8")

    violations = copy_linter.scan_repo(tmp_path)
    assert any(v.phrase == "guarantee" for v in violations)


def test_check_outcome_result_has_no_default() -> None:
    import dataclasses

    from appready_rule_engine.models import CheckOutcome

    field = CheckOutcome.__dataclass_fields__["result"]
    assert field.default is dataclasses.MISSING
    assert field.default_factory is dataclasses.MISSING
