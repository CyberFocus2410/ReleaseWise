"""Generate CycloneDX-style SBOM & audit licences for GPL/AGPL violations (NFR-SEC-004)."""

from __future__ import annotations

import importlib.metadata as meta
import json
import sys
from pathlib import Path

FORBIDDEN_LICENCES = ("GPL", "AGPL")


def collect_python_sbom() -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for dist in sorted(meta.distributions(), key=lambda d: str(d.metadata["Name"]).lower()):
        name = str(dist.metadata["Name"])
        version = str(dist.version)
        lic = str(
            dist.metadata.get("License-Expression") or dist.metadata.get("License") or "UNKNOWN"
        )
        items.append({"ecosystem": "pypi", "name": name, "version": version, "license": lic[:120]})
    return items


def collect_npm_sbom(lock_path: Path) -> list[dict[str, str]]:
    if not lock_path.exists():
        return []
    raw = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = raw.get("packages", {})
    items: list[dict[str, str]] = []
    for pkg_path, info in sorted(packages.items()):
        if not pkg_path:
            continue
        name = pkg_path.split("node_modules/")[-1]
        version = str(info.get("version", "0.0.0"))
        lic = str(info.get("license", "UNKNOWN"))
        items.append({"ecosystem": "npm", "name": name, "version": version, "license": lic[:120]})
    return items


def check_forbidden_licences(items: list[dict[str, str]]) -> list[str]:
    bad: list[str] = []
    for item in items:
        lic_upper = item["license"].upper()
        # Allow LGPL only if explicitly approved; block GPL/AGPL
        tokens = lic_upper.replace("-", " ").replace("/", " ").split()
        if any(f in tokens for f in FORBIDDEN_LICENCES):
            bad.append(f"{item['ecosystem']}:{item['name']}=={item['version']} ({item['license']})")
    return bad


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    out_path = Path(args[0]) if args else Path("sbom.json")
    py_items = collect_python_sbom()
    npm_items = collect_npm_sbom(Path("apps/web/package-lock.json"))
    components = py_items + npm_items
    bad = check_forbidden_licences(components)
    if bad:
        sys.stderr.write(f"Forbidden GPL/AGPL licence(s) found: {', '.join(bad)}\n")
        return 1
    out_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "counts": {"pypi": len(py_items), "npm": len(npm_items), "total": len(components)},
                "components": components,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    sys.stdout.write(
        f"SBOM OK: {len(components)} components (pypi={len(py_items)}, npm={len(npm_items)}), "
        f"0 GPL/AGPL violations -> {out_path}\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
