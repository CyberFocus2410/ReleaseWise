"""Zero-fallback & anti-mock repository scanner (rules.md B.2, architecture.md §7.4, PRQ-001).

Exits 0 if clean, 1 if any forbidden pattern is detected in production paths.
"""

from __future__ import annotations

import ast
import re
import sys
from dataclasses import dataclass
from pathlib import Path

PROD_PYTHON_ROOTS = ("services", "packages")
PROD_WEB_ROOTS = ("apps/web/src",)

FORBIDDEN_MODULE_RE = re.compile(r"(?:^|[._-])(mock|stub|fake|demo|noop)(?:[._-]|$)", re.IGNORECASE)
FORBIDDEN_CLASS_RE = re.compile(
    r"^(Mock|Stub|Fake|Demo|Noop|Fallback).*Engine$|^.*(Mock|Stub|Fake|Demo|Noop)Engine$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    rule: str
    message: str


def _is_in_tests_dir(path: Path) -> bool:
    return "tests" in path.parts or "test" in path.parts


def scan_python_file(path: Path, text: str) -> list[Violation]:
    """Scan a single Python source file in production paths for NF-1/NF-2 violations."""
    violations: list[Violation] = []
    rel = path.as_posix()

    if FORBIDDEN_MODULE_RE.search(path.stem):
        violations.append(
            Violation(rel, 1, "NF-1", f"Forbidden module name '{path.name}' in production path")
        )

    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError as exc:
        violations.append(Violation(rel, exc.lineno or 1, "SYNTAX", f"SyntaxError: {exc.msg}"))
        return violations

    is_evaluator_file = "rule-engine" in path.parts or "rule_engine" in path.parts

    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and FORBIDDEN_CLASS_RE.match(node.name):
            violations.append(
                Violation(rel, node.lineno, "NF-1", f"Forbidden class '{node.name}' in prod code")
            )

        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                violations.append(
                    Violation(rel, node.lineno, "NF-2", "Bare 'except:' is forbidden")
                )
            elif (
                isinstance(node.type, ast.Name)
                and node.type.id in {"Exception", "BaseException"}
                and len(node.body) == 1
                and isinstance(node.body[0], ast.Pass)
            ):
                violations.append(
                    Violation(
                        rel,
                        node.lineno,
                        "NF-2",
                        f"Swallowing 'except {node.type.id}: pass' is forbidden",
                    )
                )

        if (
            is_evaluator_file
            and isinstance(node, ast.FunctionDef)
            and node.name.startswith("eval_")
        ):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Return) and (
                    sub.value is None
                    or (isinstance(sub.value, ast.Constant) and sub.value.value is None)
                ):
                    violations.append(
                        Violation(
                            rel,
                            sub.lineno,
                            "NF-3",
                            f"Evaluator '{node.name}' must not return None",
                        )
                    )

    return violations


def scan_web_file(path: Path, text: str) -> list[Violation]:
    """Scan a TypeScript/TSX file in apps/web/src for forbidden mock/sample patterns."""
    violations: list[Violation] = []
    rel = path.as_posix()
    if FORBIDDEN_MODULE_RE.search(path.stem):
        violations.append(
            Violation(rel, 1, "NF-1", f"Forbidden web module '{path.name}' in production bundle")
        )
    for idx, line in enumerate(text.splitlines(), start=1):
        if re.search(r"\b(MockEngine|FallbackEngine|sampleFindings|demoData)\b", line):
            violations.append(
                Violation(rel, idx, "NF-8", "Forbidden mock/sample identifier in web source")
            )
    return violations


def scan_repo(root: Path) -> list[Violation]:
    """Scan all production directories under `root`."""
    violations: list[Violation] = []

    for sub in PROD_PYTHON_ROOTS:
        base = root / sub
        if not base.exists():
            continue
        for py_file in base.rglob("*.py"):
            if _is_in_tests_dir(py_file.relative_to(root)):
                continue
            rel_py = py_file.relative_to(root)
            violations.extend(scan_python_file(rel_py, py_file.read_text("utf-8")))

    for sub in PROD_WEB_ROOTS:
        base = root / sub
        if not base.exists():
            continue
        for ext in ("*.ts", "*.tsx", "*.js", "*.jsx"):
            for web_file in base.rglob(ext):
                if _is_in_tests_dir(web_file.relative_to(root)):
                    continue
                violations.extend(
                    scan_web_file(web_file.relative_to(root), web_file.read_text("utf-8"))
                )

    return violations


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    root = Path(args[0]) if args else Path.cwd()
    violations = scan_repo(root)
    if violations:
        for v in violations:
            sys.stderr.write(f"{v.path}:{v.line}: [{v.rule}] {v.message}\n")
        return 1
    sys.stdout.write(f"scan_forbidden: OK (0 violations under {root})\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
