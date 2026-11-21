"""Copy / language linter (rules.md B.8, Design.md §8.2).

Rejects user-facing strings containing banned approval/accusatory phrases.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

BANNED_PHRASES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("guarantee", re.compile(r"\bguarantee[ds]?\b", re.IGNORECASE)),
    ("guaranteed approval", re.compile(r"\bguaranteed\s+approval\b", re.IGNORECASE)),
    ("will be rejected", re.compile(r"\bwill\s+be\s+rejected\b", re.IGNORECASE)),
    ("will be approved", re.compile(r"\bwill\s+be\s+approved\b", re.IGNORECASE)),
    ("compliant", re.compile(r"\bcompliant\b", re.IGNORECASE)),
    ("you are collecting", re.compile(r"\byou\s+are\s+collecting\b", re.IGNORECASE)),
    ("violates", re.compile(r"\bviolates?\b", re.IGNORECASE)),
    ("% chance", re.compile(r"%\s*chance\b", re.IGNORECASE)),
)

COPY_ROOTS = ("apps/web/src", "packages/rulepack", "services/api/src")
COPY_EXTENSIONS = {".ts", ".tsx", ".yaml", ".yml", ".html", ".json"}


@dataclass(frozen=True)
class CopyViolation:
    path: str
    line: int
    phrase: str
    excerpt: str


def scan_text(rel_path: str, text: str) -> list[CopyViolation]:
    """Check text for banned phrases from rules.md B.8."""
    violations: list[CopyViolation] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        # FR-REP-005 / Design.md §8.3 disclaimer explicitly says "cannot guarantee approval"
        sanitized = line.replace("cannot guarantee approval", "")
        for label, pattern in BANNED_PHRASES:
            if pattern.search(sanitized):
                violations.append(CopyViolation(rel_path, idx, label, line.strip()[:120]))
    return violations


def scan_repo(root: Path) -> list[CopyViolation]:
    """Scan user-facing source and rulepack files under `root`."""
    violations: list[CopyViolation] = []
    for sub in COPY_ROOTS:
        base = root / sub
        if not base.exists():
            continue
        for file_path in base.rglob("*"):
            if not file_path.is_file():
                continue
            if file_path.suffix.lower() not in COPY_EXTENSIONS:
                continue
            if "node_modules" in file_path.parts or "tests" in file_path.parts:
                continue
            rel = file_path.relative_to(root).as_posix()
            violations.extend(scan_text(rel, file_path.read_text("utf-8")))
    return violations


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    root = Path(args[0]) if args else Path.cwd()
    violations = scan_repo(root)
    if violations:
        for v in violations:
            sys.stderr.write(f"{v.path}:{v.line}: banned phrase '{v.phrase}': {v.excerpt}\n")
        return 1
    sys.stdout.write(f"copy_linter: OK (0 violations under {root})\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
