"""Platform-granular readiness & canary gate (architecture.md §7.2, §7.3, PRQ-002, PRQ-005)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from appready_api.enums import PlatformEnum

CANARY_MAX_AGE = timedelta(minutes=60)


@dataclass(frozen=True)
class PlatformHealth:
    platform: PlatformEnum
    available: bool
    reason: str | None


@dataclass(frozen=True)
class ReadinessReport:
    ready: bool
    rulepack_loaded: bool
    platforms: dict[PlatformEnum, PlatformHealth]
    failing_components: tuple[str, ...]


def evaluate_readiness(
    *,
    db_ok: bool,
    storage_ok: bool,
    sandbox_ok: bool,
    av_ok: bool = True,
    rulepack_ok: bool,
    android_canary_status: str,
    android_canary_at: datetime | None,
    ios_canary_status: str,
    ios_canary_at: datetime | None,
    now: datetime | None = None,
) -> ReadinessReport:
    """Compute /health/ready and per-platform scan availability."""
    current = now or datetime.now(UTC)
    failing: list[str] = []
    if not db_ok:
        failing.append("db")
    if not storage_ok:
        failing.append("storage")
    if not sandbox_ok:
        failing.append("sandbox")
    if not av_ok:
        failing.append("av")
    if not rulepack_ok:
        failing.append("rulepack")

    def _platform_ok(plat: PlatformEnum, status: str, last_at: datetime | None) -> PlatformHealth:
        if not (db_ok and storage_ok and sandbox_ok and av_ok and rulepack_ok):
            return PlatformHealth(plat, False, "Core dependency unhealthy")
        if status != "PASS" or last_at is None:
            failing.append(f"canary:{plat.value}")
            return PlatformHealth(plat, False, "Engine canary failing")
        if current - last_at > CANARY_MAX_AGE:
            failing.append(f"canary_stale:{plat.value}")
            return PlatformHealth(plat, False, "Engine canary stale (>60m)")
        return PlatformHealth(plat, True, None)

    platforms = {
        PlatformEnum.ANDROID: _platform_ok(
            PlatformEnum.ANDROID, android_canary_status, android_canary_at
        ),
        PlatformEnum.IOS: _platform_ok(PlatformEnum.IOS, ios_canary_status, ios_canary_at),
    }
    return ReadinessReport(
        ready=len(failing) == 0,
        rulepack_loaded=rulepack_ok,
        platforms=platforms,
        failing_components=tuple(failing),
    )
