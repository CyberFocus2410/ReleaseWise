"""ClamAV TCP INSTREAM antivirus scanner (FR-UPL-007, FX-1).

If the AV daemon is unreachable, signatures are stale, or response is unexpected,
raises AvEngineError so the check ends in ERROR and the build stays quarantined.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path


class AvEngineError(Exception):
    """Raised when the AV engine fails, is unreachable, or has stale signatures."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class AvScanOutcome:
    clean: bool
    signature: str | None = None


def check_signature_freshness(
    version_reply: str,
    *,
    max_age_days: int = 7,
    now: datetime | None = None,
) -> None:
    """Parse ClamAV zVERSION date (e.g. 'ClamAV 1.5.5/28196/Sun Nov 29 06:25:42 2026')."""
    parts = version_reply.split("/")
    if len(parts) < 3:
        raise AvEngineError("ENGINE_CRASH", f"Unparseable ClamAV VERSION reply: {version_reply}")
    date_str = parts[2].strip()
    try:
        sig_dt = datetime.strptime(date_str, "%a %b %d %H:%M:%S %Y").replace(tzinfo=UTC)
    except ValueError as exc:
        raise AvEngineError(
            "ENGINE_CRASH", f"Invalid ClamAV signature timestamp '{date_str}'"
        ) from exc

    current = now or datetime.now(UTC)
    if current - sig_dt > timedelta(days=max_age_days):
        raise AvEngineError(
            "ENGINE_CRASH",
            f"ClamAV signatures are stale (last updated {sig_dt.date().isoformat()}).",
        )


class ClamAvTcpScanner:
    """Streams an artifact (file or in-memory bytes) to clamd over TCP INSTREAM."""

    def __init__(
        self,
        *,
        host: str,
        port: int = 3310,
        timeout_s: float = 30.0,
        max_signature_age_days: int = 7,
    ) -> None:
        self._host = host
        self._port = port
        self._timeout_s = timeout_s
        self._max_sig_age_days = max_signature_age_days

    def ping(self, *, now: datetime | None = None) -> str:
        """Verify clamd is alive and signatures are fresh."""
        try:
            with socket.create_connection((self._host, self._port), timeout=5.0) as s:
                s.sendall(b"zPING\x00")
                pong = s.recv(128).decode("utf-8", errors="replace").strip("\x00\r\n ")
            if pong != "PONG":
                raise AvEngineError("ENGINE_CRASH", f"Unexpected ClamAV PING reply: {pong}")
            with socket.create_connection((self._host, self._port), timeout=5.0) as s:
                s.sendall(b"zVERSION\x00")
                ver = s.recv(256).decode("utf-8", errors="replace").strip("\x00\r\n ")
            if "ClamAV" not in ver:
                raise AvEngineError("ENGINE_CRASH", f"Invalid ClamAV VERSION reply: {ver}")
        except OSError as exc:
            raise AvEngineError("ENGINE_CRASH", f"ClamAV unreachable: {exc}") from exc

        check_signature_freshness(ver, max_age_days=self._max_sig_age_days, now=now)
        return ver

    def scan_bytes(self, data: bytes) -> AvScanOutcome:
        """Stream in-memory bytes to clamd over INSTREAM."""
        try:
            with socket.create_connection((self._host, self._port), timeout=self._timeout_s) as s:
                s.sendall(b"zINSTREAM\x00")
                for off in range(0, len(data), 65536):
                    chunk = data[off : off + 65536]
                    s.sendall(struct.pack("!I", len(chunk)) + chunk)
                s.sendall(struct.pack("!I", 0))
                response = s.recv(4096).decode("utf-8", errors="replace").strip("\x00\r\n ")
        except OSError as exc:
            raise AvEngineError("ENGINE_CRASH", f"ClamAV unreachable: {exc}") from exc

        if response.endswith("OK"):
            return AvScanOutcome(clean=True)
        if "FOUND" in response:
            sig = response.removeprefix("stream:").removesuffix("FOUND").strip()
            return AvScanOutcome(clean=False, signature=sig)
        raise AvEngineError("ENGINE_CRASH", f"Unexpected ClamAV response: {response}")

    def scan_file(self, path: Path) -> AvScanOutcome:
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise AvEngineError("ENGINE_CRASH", f"Failed to read artifact for AV: {exc}") from exc
        return self.scan_bytes(data)
