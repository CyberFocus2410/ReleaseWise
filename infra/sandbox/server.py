"""Authenticated per-request isolated HTTP API inside the networkless sandbox_probe container.

Resource limits (calibrated for up to ~200 MiB APK/AAB/IPA corpus builds):
- MAX_BODY_BYTES: 220 MiB (oversized payloads fail immediately with HTTP 413)
- RLIMIT_CPU: 30s per request child process
- RLIMIT_AS: 768 MiB virtual memory per request child process
- RLIMIT_NOFILE: 64 open file descriptors
- Subprocess wall-clock timeout: 35s (HTTP 504 on timeout)
"""

from __future__ import annotations

import errno
import hmac
import json
import os
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SANDBOX_TOKEN = os.environ.get("APPREADY_SANDBOX_TOKEN", "")
MAX_BODY_BYTES = 220 * 1024 * 1024  # 220 MiB hard cap
MAX_CONCURRENT = int(os.environ.get("APPREADY_SANDBOX_MAX_CONCURRENT", "3"))
QUEUE_TIMEOUT_S = float(os.environ.get("APPREADY_SANDBOX_QUEUE_TIMEOUT", "10"))
_PARSE_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT)

_WORKER_PARSE_CODE = r"""
import errno, json, struct, sys, tempfile, zipfile
from pathlib import Path
sys.path.insert(0, "/app/worker")
sys.path.insert(0, "/app/api")
from appready_api.enums import ArtifactTypeEnum, PlatformEnum
from appready_worker.extractor import extract_android_evidence, extract_ios_evidence, extract_zip_to_dir
from appready_worker.intake import IntakeError, validate_and_extract_artifact

def _vm_peak_kb() -> int:
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmPeak:"):
                return int(line.split()[1])
    except Exception:
        pass
    return 0

raw_path, mode, filename, plat_str, art_str = sys.argv[1:6]
raw_file = Path(raw_path)
try:
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="extract-") as td:
        ext_dir = Path(td) / "extracted"
        if mode == "intake":
            res = validate_and_extract_artifact(raw_file, declared_filename=filename, extract_dir=ext_dir)
            print(json.dumps({"ok": True, "vm_peak_kb": _vm_peak_kb(), "data": {"sha256": res.sha256, "size_bytes": res.size_bytes, "artifact_type": res.artifact_type.value}}))
        else:
            extract_zip_to_dir(raw_file, ext_dir)
            platform = PlatformEnum(plat_str)
            art_type = ArtifactTypeEnum(art_str)
            ev = extract_android_evidence(ext_dir, art_type, raw_apk_path=raw_file) if platform is PlatformEnum.ANDROID else extract_ios_evidence(ext_dir)
            print(json.dumps({"ok": True, "vm_peak_kb": _vm_peak_kb(), "data": {"evidence": ev}}))
except IntakeError as exc:
    print(json.dumps({"ok": False, "code": exc.code, "detail": str(exc), "parser": mode, "stage": exc.stage}))
    sys.exit(2)
except (ValueError, struct.error, UnicodeDecodeError, zipfile.BadZipFile, KeyError, IndexError) as exc:
    print(json.dumps({"ok": False, "code": "upload.malformed", "detail": f"{type(exc).__name__}: {exc}", "parser": f"{plat_str.lower()}:{mode}", "stage": "parser"}))
    sys.exit(2)
except MemoryError:
    print(json.dumps({"ok": False, "code": "RESOURCE_LIMIT", "detail": "Sandbox parser exceeded memory limit"}))
    sys.exit(3)
except OSError as exc:
    if exc.errno in (errno.ENOSPC, errno.EDQUOT, errno.ENOMEM):
        print(json.dumps({"ok": False, "code": "RESOURCE_LIMIT", "detail": f"Sandbox resource limit: {exc}"}))
        sys.exit(3)
    print(json.dumps({"ok": False, "code": "upload.malformed", "detail": str(exc), "parser": f"{plat_str.lower()}:{mode}", "stage": "io"}))
    sys.exit(2)
"""


def _limit_child() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def _run_egress_probe(timeout_seconds: float = 1.5) -> dict[str, object]:
    blocked: list[str] = []
    leaked: list[str] = []
    targets = (
        ("http_tcp", "1.1.1.1", 443),
        ("dns_tcp", "8.8.8.8", 53),
        ("metadata_ip", "169.254.169.254", 80),
    )
    for label, host, port in targets:
        try:
            sock = socket.create_connection((host, port), timeout=timeout_seconds)
            sock.close()
            leaked.append(f"{label}:{host}:{port}")
        except OSError:
            blocked.append(f"{label}:{host}:{port}")
    try:
        socket.setdefaulttimeout(timeout_seconds)
        socket.getaddrinfo("example.com", 443)
        leaked.append("dns_resolve:example.com")
    except OSError:
        blocked.append("dns_resolve:example.com")
    return {"all_blocked": len(leaked) == 0, "blocked": blocked, "leaked": leaked}


class _SandboxHandler(BaseHTTPRequestHandler):
    def _authorized(self) -> bool:
        if not SANDBOX_TOKEN:
            return False
        got = self.headers.get("X-Sandbox-Token", "")
        return hmac.compare_digest(got, SANDBOX_TOKEN)

    def do_GET(self) -> None:
        if not self._authorized():
            self.send_error(401, "Unauthorized")
            return
        if self.path == "/egress-probe":
            body = json.dumps(_run_egress_probe()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/tmp-entries":
            # Used by isolation test to verify per-request req-* temp dirs are deleted
            entries = sorted(p.name for p in Path("/tmp").iterdir() if p.name.startswith("req-"))
            body = json.dumps({"req_dirs": entries}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404)

    def do_POST(self) -> None:
        if not self._authorized():
            self.send_error(401, "Unauthorized")
            return
        if self.path != "/parse":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        if length > MAX_BODY_BYTES:
            self.send_error(413, "Payload exceeds 220 MiB sandbox limit")
            return
        filename = self.headers.get("X-Filename", "artifact.apk")
        mode = self.headers.get("X-Mode", "intake")
        platform_str = self.headers.get("X-Platform", "ANDROID")
        art_str = self.headers.get("X-Artifact-Type", "APK")

        if not _PARSE_SEMAPHORE.acquire(timeout=QUEUE_TIMEOUT_S):
            body = json.dumps(
                {
                    "code": "RESOURCE_LIMIT",
                    "detail": f"Sandbox concurrency limit ({MAX_CONCURRENT}) reached",
                }
            ).encode("utf-8")
            self.send_response(429)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        try:
            with tempfile.TemporaryDirectory(
                dir="/tmp", prefix=f"req-{uuid.uuid4().hex[:8]}-"
            ) as td:
                os.chmod(td, 0o700)
                in_file = Path(td) / Path(filename).name
                remaining = length
                try:
                    with in_file.open("wb") as out_fp:
                        while remaining > 0:
                            chunk = self.rfile.read(min(1024 * 1024, remaining))
                            if not chunk:
                                break
                            out_fp.write(chunk)
                            remaining -= len(chunk)
                except OSError as exc:
                    if exc.errno in (errno.ENOSPC, errno.EDQUOT, errno.ENOMEM):
                        body = json.dumps(
                            {"code": "RESOURCE_LIMIT", "detail": f"Sandbox tmpfs limit: {exc}"}
                        ).encode("utf-8")
                        self.send_response(507)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    raise
                t0 = time.monotonic()
                ru_before = resource.getrusage(resource.RUSAGE_CHILDREN)
                try:
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            "-c",
                            _WORKER_PARSE_CODE,
                            str(in_file),
                            mode,
                            filename,
                            platform_str,
                            art_str,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=35,
                        preexec_fn=_limit_child,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    self.send_error(504, "Sandbox parse timed out")
                    return
                wall_ms = round((time.monotonic() - t0) * 1000.0, 2)
                ru_after = resource.getrusage(resource.RUSAGE_CHILDREN)
                cpu_ms = round(
                    (
                        (ru_after.ru_utime - ru_before.ru_utime)
                        + (ru_after.ru_stime - ru_before.ru_stime)
                    )
                    * 1000.0,
                    2,
                )

                if proc.returncode == 0:
                    payload = json.loads(proc.stdout.strip())
                    metrics_hdr = json.dumps(
                        {
                            "wall_ms": wall_ms,
                            "cpu_ms": cpu_ms,
                            "peak_rss_kb": ru_after.ru_maxrss,
                            "vm_peak_kb": payload.get("vm_peak_kb", 0),
                        }
                    )
                    body = json.dumps(payload["data"]).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("X-Sandbox-Metrics", metrics_hdr)
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if proc.returncode == 2 and proc.stdout.strip():
                    err = json.loads(proc.stdout.strip())
                    body = json.dumps(
                        {
                            "code": err["code"],
                            "detail": err["detail"],
                            "parser": err.get("parser", mode),
                            "stage": err.get("stage", "parser"),
                        }
                    ).encode("utf-8")
                    self.send_response(422)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if proc.returncode == 3 or proc.returncode in (137, -9):
                    err_detail = (
                        json.loads(proc.stdout.strip())["detail"]
                        if proc.stdout.strip().startswith("{")
                        else f"Sandbox child killed by resource limit (rc={proc.returncode})"
                    )
                    body = json.dumps({"code": "RESOURCE_LIMIT", "detail": err_detail}).encode(
                        "utf-8"
                    )
                    self.send_response(507)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                # Fallback for any unexpected child parser exit: map to typed 422 upload.malformed, never 500
                body = json.dumps(
                    {
                        "code": "upload.malformed",
                        "detail": proc.stderr.strip() or f"Parser exited rc={proc.returncode}",
                        "parser": f"{platform_str.lower()}:{mode}",
                        "stage": "parser",
                    }
                ).encode("utf-8")
                self.send_response(422)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        finally:
            _PARSE_SEMAPHORE.release()

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    if not SANDBOX_TOKEN:
        raise RuntimeError("APPREADY_SANDBOX_TOKEN must be set")
    ThreadingHTTPServer(("0.0.0.0", 9100), _SandboxHandler).serve_forever()


if __name__ == "__main__":
    main()
