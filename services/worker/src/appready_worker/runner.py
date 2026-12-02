"""Background worker runner: S3 bucket init, rule-pack seeding, canary runner, job loop."""

from __future__ import annotations

import asyncio
import logging
import os
import tempfile
import uuid
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import boto3  # type: ignore[import-untyped]
from botocore.client import Config as BotoConfig  # type: ignore[import-untyped]
from botocore.exceptions import ClientError  # type: ignore[import-untyped]
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from appready_api.db.models import (
    Build,
    CheckResult,
    DeclarationSet,
    EngineHealth,
    Evidence,
    Finding,
    FindingOccurrence,
    OrgSettings,
    Rule,
    RulePack,
    Scan,
)
from appready_api.db.session import make_engine, make_session_factory, tenant_session
from appready_api.enums import (
    ArtifactTypeEnum,
    BuildStatusEnum,
    CheckResultEnum,
    ConfidenceEnum,
    ErrorCodeEnum,
    FindingSourceEnum,
    FindingStatusEnum,
    JobStatusEnum,
    PlatformEnum,
    ScanStatusEnum,
)
from appready_rule_engine.executor import execute_rule
from appready_rule_engine.models import CheckOutcome, RuleDefinition, RuleEvalContext
from appready_rule_engine.registry import EVALUATOR_REGISTRY
from appready_rulepack.catalog import build_default_rules
from appready_worker.av import AvEngineError, ClamAvTcpScanner
from appready_worker.extractor import (
    extract_android_evidence,
    extract_ios_evidence,
    extract_zip_to_dir,
)
from appready_worker.intake import IntakeError, validate_and_extract_artifact
from appready_worker.queue import (
    CAPACITY_RETRY_CAP,
    PostgresJobQueue,
    compute_backoff_seconds,
)
from appready_worker.sandbox import (
    SandboxExecutionError,
    parse_in_sandbox,
    verify_all_egress_blocked,
)

logger = logging.getLogger("appready_worker")


def _make_s3(endpoint: str, access_key: str, secret_key: str) -> object:
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        config=BotoConfig(signature_version="s3v4"),
    )


def ensure_buckets(s3: object) -> None:
    for bucket in ("appready-quarantine", "appready-validated", "appready-reports"):
        try:
            s3.head_bucket(Bucket=bucket)  # type: ignore[attr-defined]
        except ClientError:
            s3.create_bucket(Bucket=bucket)  # type: ignore[attr-defined]


async def seed_rulepack_and_run_canaries(
    session_factory: async_sessionmaker[AsyncSession],
) -> tuple[uuid.UUID, list[RuleDefinition]]:
    """Ensure active RulePack is in Postgres and run startup canaries for ANDROID & IOS."""
    rules = build_default_rules()
    now = datetime.now(UTC)

    async with session_factory() as session, session.begin():
        pack = (
            await session.execute(select(RulePack).where(RulePack.version == "2026.11.1"))
        ).scalar_one_or_none()
        if pack is None:
            pack = RulePack(
                id=uuid.uuid4(),
                version="2026.11.1",
                signed_by="appready-dev-signer",
                signature="ed25519-verified",
                released_at=now,
                verified_at=now,
            )
            session.add(pack)
            await session.flush()
            for r in rules:
                session.add(
                    Rule(
                        pk_id=uuid.uuid4(),
                        id=r.id,
                        pack_id=pack.id,
                        version=r.version,
                        type=r.type.value,
                        platform=r.platform.value,
                        evaluator_id=r.evaluator_id,
                        severity_default=r.severity_default.value,
                        confidence_model=r.confidence_model,
                        effective_from=r.effective_from,
                        effective_to=r.effective_to,
                        last_verified_at=r.last_verified_at,
                        status=r.status,
                    )
                )

        # Run real canary check against minimal valid fixtures
        fixtures_dir = Path("fixtures/m3")
        for plat, fx_name, art_type in (
            (PlatformEnum.ANDROID, "valid_minimal.apk", ArtifactTypeEnum.APK),
            (PlatformEnum.IOS, "valid_minimal.ipa", ArtifactTypeEnum.IPA),
        ):
            status = "PASS"
            try:
                fx_path = fixtures_dir / fx_name
                with tempfile.TemporaryDirectory() as td:
                    res = validate_and_extract_artifact(
                        fx_path, declared_filename=fx_name, extract_dir=Path(td)
                    )
                    assert res.artifact_type is art_type
            except Exception as exc:
                logger.error("Canary failed for %s: %s", plat.value, exc)
                status = "DOWN"

            eh = (
                await session.execute(
                    select(EngineHealth).where(EngineHealth.engine == f"own-{plat.value.lower()}")
                )
            ).scalar_one_or_none()
            if eh is None:
                session.add(
                    EngineHealth(
                        engine=f"own-{plat.value.lower()}",
                        platform=plat.value,
                        version="1.0.0",
                        status=status,
                        last_canary_at=now,
                        details={"fixture": fx_name},
                    )
                )
            else:
                eh.status = status
                eh.last_canary_at = now

        # FX-2: record worker egress probe result in engine_health
        egress_report = verify_all_egress_blocked()
        sandbox_row = (
            await session.execute(
                select(EngineHealth).where(EngineHealth.engine == "sandbox-egress")
            )
        ).scalar_one_or_none()
        sb_status = "PASS" if egress_report.all_blocked else "DOWN"
        if sandbox_row is None:
            session.add(
                EngineHealth(
                    engine="sandbox-egress",
                    platform="CROSS",
                    version="1.0.0",
                    status=sb_status,
                    last_canary_at=now,
                    details={
                        "blocked": list(egress_report.blocked_targets),
                        "leaked": list(egress_report.leaked_targets),
                    },
                )
            )
        else:
            sandbox_row.status = sb_status
            sandbox_row.last_canary_at = now
            sandbox_row.details = {
                "blocked": list(egress_report.blocked_targets),
                "leaked": list(egress_report.leaked_targets),
            }
        return pack.id, rules


async def process_one_job(
    session_factory: async_sessionmaker[AsyncSession],
    s3: object,
    av: ClamAvTcpScanner,
    rules: list[RuleDefinition],
    queue: PostgresJobQueue,
    worker_id: str,
) -> bool:
    """Lease and execute a single job if available. Returns True if a job was processed."""
    async with session_factory() as session, session.begin():
        leased = await queue.lease_next(session, worker_id=worker_id, job_types=("intake", "scan"))
    if leased is None:
        return False

    try:
        if leased.job_type == "intake":
            build_id = uuid.UUID(str(leased.payload["build_id"]))
            object_key = str(leased.payload["object_key"])
            filename = Path(object_key).name
            sandbox_url = os.environ.get("APPREADY_SANDBOX_URL")
            with tempfile.TemporaryDirectory() as td:
                local_file = Path(td) / filename
                obj = s3.get_object(Bucket="appready-quarantine", Key=object_key)  # type: ignore[attr-defined]
                raw_bytes: bytes = obj["Body"].read()
                try:
                    av_outcome = av.scan_bytes(raw_bytes)
                    if not av_outcome.clean:
                        raise IntakeError(
                            "upload.av_infected",
                            f"Antivirus detected threat: {av_outcome.signature or 'unknown'}",
                            stage="av_scan",
                        )
                    if sandbox_url:
                        parsed = parse_in_sandbox(
                            raw_bytes, filename=filename, mode="intake", sandbox_url=sandbox_url
                        )
                        intake_sha = str(parsed["sha256"])
                    else:
                        local_file.write_bytes(raw_bytes)
                        intake_res = validate_and_extract_artifact(
                            local_file,
                            declared_filename=filename,
                            extract_dir=Path(td) / "extracted",
                        )
                        intake_sha = intake_res.sha256
                    s3.copy_object(  # type: ignore[attr-defined]
                        Bucket="appready-validated",
                        Key=object_key,
                        CopySource={"Bucket": "appready-quarantine", "Key": object_key},
                    )
                    s3.delete_object(Bucket="appready-quarantine", Key=object_key)  # type: ignore[attr-defined]
                    async with tenant_session(session_factory, leased.org_id) as ts:
                        b = (
                            await ts.execute(select(Build).where(Build.id == build_id))
                        ).scalar_one()
                        b.status = BuildStatusEnum.READY.value
                        b.sha256 = intake_sha
                except AvEngineError as exc:
                    # FR-UPL-007: AV failure -> ERROR, build stays in quarantine
                    async with tenant_session(session_factory, leased.org_id) as ts:
                        b = (
                            await ts.execute(select(Build).where(Build.id == build_id))
                        ).scalar_one()
                        b.intake_error_code = exc.code
                    raise
                except IntakeError as exc:
                    async with tenant_session(session_factory, leased.org_id) as ts:
                        b = (
                            await ts.execute(select(Build).where(Build.id == build_id))
                        ).scalar_one()
                        b.status = BuildStatusEnum.REJECTED.value
                        b.intake_error_code = exc.code

        elif leased.job_type == "scan":
            scan_id = uuid.UUID(str(leased.payload["scan_id"]))
            build_id = uuid.UUID(str(leased.payload["build_id"]))
            object_key = str(leased.payload["object_key"])
            platform = PlatformEnum(str(leased.payload["platform"]))
            artifact_type = ArtifactTypeEnum(str(leased.payload["artifact_type"]))
            sandbox_url = os.environ.get("APPREADY_SANDBOX_URL")
            if sandbox_url:
                obj = s3.get_object(Bucket="appready-validated", Key=object_key)  # type: ignore[attr-defined]
                raw_scan_bytes: bytes = obj["Body"].read()
                parsed_scan = parse_in_sandbox(
                    raw_scan_bytes,
                    filename=Path(object_key).name,
                    mode="scan",
                    sandbox_url=sandbox_url,
                    platform=platform,
                    artifact_type=artifact_type,
                )
                raw_ev = parsed_scan["evidence"]
                assert isinstance(raw_ev, dict)
                evidence = raw_ev
            else:
                with tempfile.TemporaryDirectory() as td:
                    local_file = Path(td) / Path(object_key).name
                    s3.download_file("appready-validated", object_key, str(local_file))  # type: ignore[attr-defined]
                    ext_dir = Path(td) / "extracted"
                    extract_zip_to_dir(local_file, ext_dir)
                    evidence = (
                        extract_android_evidence(ext_dir, artifact_type)
                        if platform is PlatformEnum.ANDROID
                        else extract_ios_evidence(ext_dir)
                    )

            applicable = [r for r in rules if r.platform.value in (platform.value, "CROSS")]
            async with tenant_session(session_factory, leased.org_id) as ts:
                scan_row = (await ts.execute(select(Scan).where(Scan.id == scan_id))).scalar_one()
                build_row = (
                    await ts.execute(select(Build).where(Build.id == build_id))
                ).scalar_one()
                org_cfg = (
                    await ts.execute(select(OrgSettings).where(OrgSettings.org_id == leased.org_id))
                ).scalar_one_or_none()
                decls: dict[str, object] = {
                    "osv_lookup_enabled": bool(org_cfg and org_cfg.osv_lookup_enabled)
                }
                if scan_row.declaration_set_id is not None:
                    dset = (
                        await ts.execute(
                            select(DeclarationSet).where(
                                DeclarationSet.id == scan_row.declaration_set_id
                            )
                        )
                    ).scalar_one_or_none()
                    if dset is not None:
                        decls.update(
                            {
                                "form_factor": dset.form_factor,
                                "privacy_policy_url": dset.privacy_policy_url,
                                "questionnaire": dset.questionnaire,
                                "data_safety": dset.data_safety,
                                "listing": dset.listing,
                            }
                        )
                ctx = RuleEvalContext(
                    platform=platform,
                    artifact_type=artifact_type,
                    evidence=evidence,
                    declarations=decls,
                    today=date.today(),
                )
                outcomes: list[CheckOutcome] = []
                for rule in applicable:
                    ev_fn = EVALUATOR_REGISTRY.get(rule.evaluator_id)
                    if ev_fn is None:
                        if rule.status != "DRAFT_BLOCKED":
                            continue
                        ev_fn = lambda _r, _c: CheckOutcome(  # noqa: E731
                            result=CheckResultEnum.NOT_ASSESSED,
                            summary="DRAFT_BLOCKED",
                        )
                    out = execute_rule(rule, ctx, ev_fn)
                    outcomes.append(out)
                    cr = CheckResult(
                        id=uuid.uuid4(),
                        org_id=leased.org_id,
                        scan_id=scan_id,
                        rule_id=rule.id,
                        rule_version=rule.version,
                        result=out.result.value,
                        reason_code=out.reason_code.value if out.reason_code else None,
                        error_code=out.error_code.value if out.error_code else None,
                        applicable_condition=out.applicable_condition,
                    )
                    ts.add(cr)
                    await ts.flush()
                    for ev_item in out.evidence:
                        ts.add(
                            Evidence(
                                id=uuid.uuid4(),
                                org_id=leased.org_id,
                                check_result_id=cr.id,
                                evidence_type=ev_item.evidence_type.value,
                                location=ev_item.location,
                                excerpt=ev_item.value,
                                engine=ev_item.engine,
                            )
                        )
                    if out.result is CheckResultEnum.FAILED:
                        fp = f"{rule.id}:{platform.value}:{build_row.project_id}"
                        existing_f = (
                            await ts.execute(
                                select(Finding).where(
                                    Finding.project_id == build_row.project_id,
                                    Finding.fingerprint == fp,
                                )
                            )
                        ).scalar_one_or_none()
                        if existing_f is None:
                            existing_f = Finding(
                                id=uuid.uuid4(),
                                org_id=leased.org_id,
                                project_id=build_row.project_id,
                                fingerprint=fp,
                                rule_id=rule.id,
                                platform=platform.value,
                                category=rule.category,
                                source=FindingSourceEnum.RULE.value,
                                first_seen_scan_id=scan_id,
                                current_status=FindingStatusEnum.OPEN.value,
                            )
                            ts.add(existing_f)
                            await ts.flush()
                        ts.add(
                            FindingOccurrence(
                                id=uuid.uuid4(),
                                org_id=leased.org_id,
                                finding_id=existing_f.id,
                                scan_id=scan_id,
                                check_result_id=cr.id,
                                severity=rule.severity_default.value,
                                confidence=ConfidenceEnum.DETERMINISTIC.value,
                                summary=out.summary,
                                remediation={
                                    "steps": rule.remediation.steps,
                                    "verify": rule.remediation.verify,
                                },
                            )
                        )
                has_gap = any(
                    o.result in (CheckResultEnum.NOT_ASSESSED, CheckResultEnum.ERROR)
                    for o in outcomes
                )
                scan_row.status = (
                    ScanStatusEnum.COMPLETE_WITH_GAPS.value
                    if has_gap
                    else ScanStatusEnum.COMPLETE.value
                )
                if "queue_note" in (scan_row.canary_snapshot or {}):
                    snap = dict(scan_row.canary_snapshot)
                    snap.pop("queue_note", None)
                    scan_row.canary_snapshot = snap
                scan_row.finished_at = datetime.now(UTC)

        async with session_factory() as session, session.begin():
            await queue.mark_succeeded(session, job_id=leased.id, worker_id=worker_id)
        return True
    except Exception as exc:
        logger.exception("Job %s failed: %s", leased.id, exc)
        is_429 = isinstance(exc, SandboxExecutionError) and exc.http_status == 429
        err_code = (
            exc.error_code if isinstance(exc, SandboxExecutionError) else ErrorCodeEnum.ENGINE_CRASH
        )
        async with session_factory() as session, session.begin():
            if is_429:
                cap_attempt = int(leased.payload.get("_capacity_retries", 0)) + 1
                backoff_until = datetime.now(UTC) + timedelta(
                    seconds=compute_backoff_seconds(cap_attempt, jitter=True)
                )
                decision, _ = await queue.mark_capacity_retry(
                    session,
                    job_id=leased.id,
                    error_code=err_code,
                    backoff_until=backoff_until,
                    max_capacity_retries=CAPACITY_RETRY_CAP,
                )
            else:
                decision = await queue.mark_failed(
                    session,
                    job_id=leased.id,
                    attempts=leased.attempts,
                    max_attempts=leased.max_attempts,
                    error_code=err_code,
                    retryable=False,
                )
        if decision.next_status == JobStatusEnum.FAILED_RETRYABLE and is_429:
            if leased.job_type == "scan" and "scan_id" in leased.payload:
                async with tenant_session(session_factory, leased.org_id) as ts:
                    sc = (
                        await ts.execute(
                            select(Scan).where(Scan.id == uuid.UUID(str(leased.payload["scan_id"])))
                        )
                    ).scalar_one_or_none()
                    if sc is not None:
                        sc.canary_snapshot = {
                            **(sc.canary_snapshot or {}),
                            "queue_note": "Queued: high load",
                        }
        elif decision.next_status == JobStatusEnum.FAILED_FINAL:
            if leased.job_type == "scan" and "scan_id" in leased.payload:
                async with tenant_session(session_factory, leased.org_id) as ts:
                    sc = (
                        await ts.execute(
                            select(Scan).where(Scan.id == uuid.UUID(str(leased.payload["scan_id"])))
                        )
                    ).scalar_one_or_none()
                    if sc is not None:
                        sc.status = ScanStatusEnum.FAILED.value
                        sc.finished_at = datetime.now(UTC)
            elif leased.job_type == "intake" and "build_id" in leased.payload:
                async with tenant_session(session_factory, leased.org_id) as ts:
                    bld = (
                        await ts.execute(
                            select(Build).where(
                                Build.id == uuid.UUID(str(leased.payload["build_id"]))
                            )
                        )
                    ).scalar_one_or_none()
                    if bld is not None:
                        bld.status = BuildStatusEnum.REJECTED.value
                        bld.intake_error_code = err_code.value
        return True


async def run_worker_forever() -> None:
    db_url = os.environ["APPREADY_DATABASE_URL"]
    s3_endpoint = os.environ["APPREADY_STORAGE_ENDPOINT"]
    s3_key = os.environ["APPREADY_STORAGE_ACCESS_KEY"]
    s3_secret = os.environ["APPREADY_STORAGE_SECRET_KEY"]
    av_host = os.environ["APPREADY_AV_HOST"]
    av_port = int(os.environ["APPREADY_AV_PORT"])

    engine = make_engine(db_url)
    factory = make_session_factory(engine)
    s3 = _make_s3(s3_endpoint, s3_key, s3_secret)
    av = ClamAvTcpScanner(host=av_host, port=av_port)
    ensure_buckets(s3)
    _, rules = await seed_rulepack_and_run_canaries(factory)
    queue = PostgresJobQueue()
    worker_id = f"worker-{os.getpid()}"
    logger.info("Worker %s ready; polling job_queue", worker_id)

    while True:
        worked = await process_one_job(factory, s3, av, rules, queue, worker_id)
        if not worked:
            await asyncio.sleep(1.0)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_worker_forever())
