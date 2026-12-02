"""Cross-platform quality & security gate (--quick/--full, parallel, Docker E2E, Trivy, Cosign)."""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _fail_not_run(suite: str, reason: str) -> None:
    print(f"SUITE NOT RUN: {suite} ({reason})", file=sys.stderr, flush=True)
    raise SystemExit(1)


def _run(label: str, cmd: list[str], cwd: Path = ROOT, env: dict[str, str] | None = None) -> None:
    print(f"=== {label} ===", flush=True)
    res = subprocess.run(cmd, cwd=cwd, env=env, check=False)
    if res.returncode != 0:
        raise SystemExit(res.returncode)


def _run_parallel(tasks: list[tuple[str, list[str], Path, dict[str, str]]]) -> None:
    print(f"=== parallel-static ({len(tasks)} checks) ===", flush=True)
    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futs = [
            (
                label,
                pool.submit(
                    subprocess.run,
                    cmd,
                    cwd=cwd,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                ),
            )
            for label, cmd, cwd, env in tasks
        ]
        for label, fut in futs:
            res = fut.result()
            if res.stdout:
                print(f"[{label}]\n{res.stdout.rstrip()}", flush=True)
            if res.stderr:
                print(res.stderr.rstrip(), file=sys.stderr, flush=True)
            if res.returncode != 0:
                print(f"FAILED: {label} (rc={res.returncode})", file=sys.stderr, flush=True)
                raise SystemExit(res.returncode)


def _ensure_docker_and_test_db(env: dict[str, str]) -> None:
    if not shutil.which("docker"):
        _fail_not_run("docker-stack", "docker CLI not found")
    needed = [
        "infra-postgres-1",
        "infra-seaweedfs-1",
        "infra-clamav-1",
        "infra-sandbox_probe-1",
        "infra-worker-1",
    ]
    all_running = all(
        subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", c],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        == "true"
        for c in needed
    )
    if not all_running:
        compose_up = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(ROOT / "infra" / "docker-compose.yml"),
                "up",
                "-d",
                "postgres",
                "seaweedfs",
                "clamav",
                "sandbox_probe",
                "worker",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if compose_up.returncode != 0:
            _fail_not_run("docker-stack", compose_up.stderr.strip() or "docker compose up failed")

    for _ in range(30):
        pg = subprocess.run(
            ["docker", "exec", "infra-postgres-1", "pg_isready", "-U", "appready_migrator"],
            capture_output=True,
            check=False,
        )
        if pg.returncode == 0:
            break
        time.sleep(0.5)
    else:
        _fail_not_run("postgres", "pg_isready timed out")

    chk = subprocess.run(
        [
            "docker",
            "exec",
            "infra-postgres-1",
            "psql",
            "-U",
            "appready_migrator",
            "-d",
            "postgres",
            "-tAc",
            "SELECT 1 FROM pg_database WHERE datname='appready_test'",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    if chk.stdout.strip() != "1":
        subprocess.run(
            [
                "docker",
                "exec",
                "infra-postgres-1",
                "psql",
                "-U",
                "appready_migrator",
                "-d",
                "postgres",
                "-c",
                "CREATE DATABASE appready_test;",
            ],
            check=True,
        )


def _wait_http(url: str, timeout_s: float = 45.0) -> None:
    import urllib.request

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status < 500:
                    return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {url}")


def _start_containerized_e2e(
    py: str, env: dict[str, str], pg_host: str, pg_port: str
) -> list[subprocess.Popen[bytes]]:
    procs: list[subprocess.Popen[bytes]] = []
    dev_url = (
        f"postgresql+asyncpg://appready_migrator:appready_migrator_dev@{pg_host}:{pg_port}/appready"
    )
    subprocess.run(
        [py, "-m", "alembic", "-c", "services/api/alembic.ini", "upgrade", "head"],
        cwd=ROOT,
        env={**env, "APPREADY_MIGRATION_DATABASE_URL": dev_url},
        check=True,
    )
    for cname in ("appready-gate-api", "appready-gate-web"):
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True, check=False)

    procs.append(
        subprocess.Popen(
            [py, "tools/dev_oidc.py"],
            cwd=ROOT,
            env={**env, "DEV_OIDC_HOST": "0.0.0.0"},
        )
    )
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            "appready-gate-api",
            "--network",
            "infra_default",
            "--add-host",
            "host.docker.internal:host-gateway",
            "-p",
            "127.0.0.1:8000:8000",
            "-e",
            "APPREADY_APP_ENV=development",
            "-e",
            "APPREADY_ENGINE_MODE=real",
            "-e",
            "APPREADY_DATABASE_URL=postgresql+asyncpg://appready_migrator:appready_migrator_dev@postgres:5432/appready",
            "-e",
            "APPREADY_STORAGE_ENDPOINT=http://seaweedfs:8333",
            "-e",
            "APPREADY_STORAGE_PUBLIC_ENDPOINT=http://127.0.0.1:9000",
            "-e",
            "APPREADY_STORAGE_ACCESS_KEY=appready_minio",
            "-e",
            "APPREADY_STORAGE_SECRET_KEY=appready_minio_dev",
            "-e",
            "APPREADY_OIDC_ISSUER=http://127.0.0.1:9090",
            "-e",
            "APPREADY_OIDC_AUDIENCE=appready-api",
            "-e",
            "APPREADY_OIDC_JWKS_URL=http://host.docker.internal:9090/.well-known/jwks.json",
            "-e",
            "APPREADY_AV_HOST=clamav",
            "-e",
            "APPREADY_AV_PORT=3310",
            "-e",
            "APPREADY_RULEPACK_PATH=/app/packages/rulepack/inputs/verified-policy.yaml",
            "appready-api:prod",
        ],
        check=True,
    )
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            "appready-gate-web",
            "-p",
            "127.0.0.1:3000:3000",
            "appready-web:e2e",
        ],
        check=True,
    )
    _wait_http("http://127.0.0.1:9090/.well-known/jwks.json")
    _wait_http("http://127.0.0.1:8000/api/v1/health/live")
    _wait_http("http://127.0.0.1:3000/signin")
    return procs


def _ensure_prod_images() -> None:
    images = [
        ("appready-api:prod", ROOT / "infra" / "Dockerfile.api", ROOT),
        ("appready-worker:prod", ROOT / "infra" / "Dockerfile.worker", ROOT),
        ("appready-web:e2e", ROOT / "infra" / "Dockerfile.web", ROOT / "apps" / "web"),
    ]
    for tag, dockerfile, ctx in images:
        chk = subprocess.run(["docker", "image", "inspect", tag], capture_output=True, check=False)
        if chk.returncode != 0:
            _run(f"build-{tag}", ["docker", "build", "-t", tag, "-f", str(dockerfile), str(ctx)])


def _run_trivy_and_cosign() -> None:
    _ensure_prod_images()
    for tag in ("appready-api:prod", "appready-worker:prod", "appready-web:e2e"):
        _run(
            f"trivy-{tag}",
            [
                "docker",
                "run",
                "--rm",
                "-v",
                "/var/run/docker.sock:/var/run/docker.sock",
                "aquasec/trivy:latest",
                "image",
                "--severity",
                "CRITICAL,HIGH",
                "--ignore-unfixed",
                "--exit-code",
                "1",
                tag,
            ],
        )

    cosign_dir = ROOT / "infra" / "cosign"
    cosign_dir.mkdir(parents=True, exist_ok=True)
    cosign_pw = os.environ.get("COSIGN_PASSWORD", "appready-local-ci-key")
    if not (cosign_dir / "cosign.key").exists():
        _run(
            "cosign-keygen",
            [
                "docker",
                "run",
                "--rm",
                "-e",
                f"COSIGN_PASSWORD={cosign_pw}",
                "-v",
                f"{cosign_dir}:/work",
                "-w",
                "/work",
                "gcr.io/projectsigstore/cosign:v2.4.1",
                "generate-key-pair",
            ],
        )
    digests = subprocess.run(
        [
            "docker",
            "inspect",
            "--format",
            "{{.RepoTags}} {{.Id}}",
            "appready-api:prod",
            "appready-worker:prod",
            "appready-web:e2e",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    (cosign_dir / "image-digests.txt").write_text(digests, encoding="ascii")
    _run(
        "cosign-sign",
        [
            "docker",
            "run",
            "--rm",
            "-e",
            f"COSIGN_PASSWORD={cosign_pw}",
            "-v",
            f"{cosign_dir}:/work",
            "-w",
            "/work",
            "gcr.io/projectsigstore/cosign:v2.4.1",
            "sign-blob",
            "--yes",
            "--tlog-upload=false",
            "--key",
            "cosign.key",
            "--output-signature",
            "image-digests.sig",
            "image-digests.txt",
        ],
    )
    _run(
        "cosign-verify",
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{cosign_dir}:/work",
            "-w",
            "/work",
            "gcr.io/projectsigstore/cosign:v2.4.1",
            "verify-blob",
            "--insecure-ignore-tlog=true",
            "--key",
            "cosign.pub",
            "--signature",
            "image-digests.sig",
            "image-digests.txt",
        ],
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    is_quick = "--quick" in args
    mode = "quick" if is_quick else "full"
    t0 = time.monotonic()

    py = sys.executable
    npm = shutil.which("npm.cmd") or shutil.which("npm") or "npm"

    env = os.environ.copy()
    env.setdefault("APPREADY_SANDBOX_TOKEN", secrets.token_hex(16))
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(ROOT / "services" / "api" / "src"),
            str(ROOT / "services" / "worker" / "src"),
            str(ROOT / "packages" / "rule-engine" / "src"),
            str(ROOT / "packages" / "rulepack" / "src"),
        ]
    )
    pg_host = env.get("APPREADY_TEST_PG_HOST", "127.0.0.1")
    pg_port = env.get("APPREADY_TEST_PG_PORT", "15432")
    test_admin_url = f"postgresql+asyncpg://appready_migrator:appready_migrator_dev@{pg_host}:{pg_port}/appready_test"
    env.setdefault("APPREADY_TEST_PG_ADMIN_URL", test_admin_url)
    env.setdefault(
        "APPREADY_TEST_PG_APP_URL",
        f"postgresql+asyncpg://appready_app:appready_app_dev@{pg_host}:{pg_port}/appready_test",
    )
    env.setdefault(
        "APPREADY_TEST_PG_AI_URL",
        f"postgresql+asyncpg://appready_ai:appready_ai_dev@{pg_host}:{pg_port}/appready_test",
    )
    env.setdefault("APPREADY_TEST_PG_URL", test_admin_url)
    env.setdefault("APPREADY_MIGRATION_DATABASE_URL", test_admin_url)

    gitleaks = shutil.which("gitleaks") or shutil.which("gitleaks.exe")
    if not gitleaks:
        _fail_not_run("gitleaks", "gitleaks binary not found")

    _run_parallel(
        [
            ("scan-forbidden", [py, "tools/scan_forbidden.py", "."], ROOT, env),
            ("copy-linter", [py, "tools/copy_linter.py", "."], ROOT, env),
            ("gitleaks", [gitleaks, "detect", "--source", ".", "--no-banner"], ROOT, env),
            (
                "ruff",
                [py, "-m", "ruff", "check", "services", "packages", "tools", "tests"],
                ROOT,
                env,
            ),
            (
                "mypy-strict",
                [
                    py,
                    "-m",
                    "mypy",
                    "--strict",
                    "services/api/src",
                    "services/worker/src",
                    "packages/rulepack/src",
                ],
                ROOT,
                env,
            ),
            ("web-typecheck", [npm, "run", "typecheck"], ROOT / "apps" / "web", env),
            ("web-lint", [npm, "run", "lint"], ROOT / "apps" / "web", env),
        ]
    )

    _run("test-zero-fallback", [py, "-m", "pytest", "tests/zero_fallback", "-q"], env=env)
    _run(
        "test-rule-fixtures",
        [
            py,
            "-m",
            "pytest",
            "tests/unit/test_m5_rule_engine_and_pack.py",
            "tests/unit/test_m6_android_rules.py",
            "tests/unit/test_m7_ios_rules.py",
            "tests/unit/test_all_rule_fixtures.py",
            "-q",
        ],
        env=env,
    )
    _run(
        "test-unit",
        [
            py,
            "-m",
            "pytest",
            "tests/unit",
            "--ignore=tests/unit/test_m5_rule_engine_and_pack.py",
            "--ignore=tests/unit/test_m6_android_rules.py",
            "--ignore=tests/unit/test_m7_ios_rules.py",
            "--ignore=tests/unit/test_all_rule_fixtures.py",
            "-q",
        ],
        env=env,
    )
    _run(
        "test-fuzz-replay",
        [py, "-m", "pytest", "tests/fuzz/test_parsers_fuzz.py", "-q"],
        env={**env, "APPREADY_FUZZ_EXAMPLES": "20"},
    )
    _ensure_docker_and_test_db(env)
    _run(
        "migrations-test-db",
        [py, "-m", "alembic", "-c", "services/api/alembic.ini", "upgrade", "head"],
        env=env,
    )
    _run("test-security", [py, "-m", "pytest", "tests/security", "-q"], env=env)

    if is_quick:
        elapsed = time.monotonic() - t0
        print(f"GATE PASSED (--{mode}) in {elapsed:.2f}s")
        return 0

    _run("corpus-run", [py, "tools/corpus_runner.py"], env=env)
    _run("ground-truth-diff", [py, "tools/ground_truth_diff.py"], env=env)
    corpus_dir = env.get(
        "APPREADY_CORPUS_DIR", str(Path(env.get("TEMP", "/tmp")) / "appready-corpus")
    )
    _run(
        "fuzz-smoke-60s",
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "infra_sandbox_internal",
            "-v",
            f"{ROOT}:/work",
            "-v",
            f"{corpus_dir}:/corpus:ro",
            "-w",
            "/work",
            "-e",
            f"APPREADY_SANDBOX_TOKEN={env['APPREADY_SANDBOX_TOKEN']}",
            "-e",
            "APPREADY_CORPUS_DIR=/corpus",
            "python:3.12-slim",
            "python3",
            "tools/mutation_fuzz_sandbox.py",
            "--seconds",
            "60",
        ],
        env=env,
    )
    _run("test-integration", [py, "-m", "pytest", "tests/integration", "-q"], env=env)
    _run_trivy_and_cosign()

    pw_bin = (
        ROOT
        / "apps"
        / "web"
        / "node_modules"
        / ".bin"
        / ("playwright.cmd" if os.name == "nt" else "playwright")
    )
    if not pw_bin.exists():
        _fail_not_run("playwright-e2e-axe", f"Playwright binary missing at {pw_bin}")

    ci_procs: list[subprocess.Popen[bytes]] = []
    try:
        print("=== start-containerized-e2e ===", flush=True)
        ci_procs = _start_containerized_e2e(py, env, pg_host, pg_port)
        _run(
            "playwright-e2e-axe",
            [str(pw_bin), "test", "--reporter=list"],
            cwd=ROOT / "apps" / "web",
            env=env,
        )
    finally:
        for cname in ("appready-gate-api", "appready-gate-web"):
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True, check=False)
        for p in ci_procs:
            p.terminate()
        for p in ci_procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()

    _run("test-chaos", [py, "-m", "pytest", "tests/chaos", "-q"], env=env)
    _run("npm-audit", [npm, "audit", "--audit-level=high"], cwd=ROOT / "apps" / "web", env=env)
    _run("pip-audit", [py, "-m", "pip_audit"], env=env)
    _run("sbom", [py, "tools/generate_sbom.py"], env=env)

    elapsed = time.monotonic() - t0
    print(f"GATE PASSED (--{mode}) in {elapsed:.2f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
