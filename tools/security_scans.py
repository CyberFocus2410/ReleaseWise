"""Security scan runner: gitleaks (repo + history) and OWASP ZAP baseline."""

from __future__ import annotations

import shutil
import subprocess
import sys


def main() -> int:
    gitleaks = shutil.which("gitleaks") or shutil.which("gitleaks.exe")
    if not gitleaks:
        print("SUITE NOT RUN: gitleaks (binary not found)", file=sys.stderr)
        return 1
    print("=== gitleaks (repo + git history) ===", flush=True)
    r1 = subprocess.run([gitleaks, "detect", "--source", ".", "--no-banner"], check=False)
    if r1.returncode != 0:
        return r1.returncode

    if not shutil.which("docker"):
        print("SUITE NOT RUN: owasp-zap-baseline (docker not found)", file=sys.stderr)
        return 1
    for target in (
        "http://host.docker.internal:3000",
        "http://host.docker.internal:8000/api/v1/status",
    ):
        print(f"=== owasp-zap-baseline: {target} ===", flush=True)
        r2 = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--add-host=host.docker.internal:host-gateway",
                "ghcr.io/zaproxy/zaproxy:stable",
                "zap-baseline.py",
                "-t",
                target,
                "-m",
                "1",
            ],
            check=False,
        )
        # ZAP returns 2 for WARN-only when -I is not set, 1/3 for FAIL
        if r2.returncode not in (0, 2):
            return r2.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
