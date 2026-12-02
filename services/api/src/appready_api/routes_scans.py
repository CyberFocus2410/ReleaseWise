"""Additional MVP API routers: readiness, scans, declarations, findings, reports, rules, orgs."""

from __future__ import annotations

import hashlib
import os
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from appready_api.ai_gateway import AiFindingInput, request_ai_explanation
from appready_api.audit import record_audit_event
from appready_api.auth.oidc import AuthenticatedPrincipal
from appready_api.auth.rbac import Permission, require_permission
from appready_api.auth.session import get_authenticated_principal as _get_principal
from appready_api.compare import FindingRef, compare_scans
from appready_api.db.models import (
    AuditEvent,
    Build,
    CheckResult,
    DeclarationSet,
    EngineHealth,
    Finding,
    FindingOccurrence,
    FindingStatusEvent,
    JobQueue,
    OrgSettings,
    Project,
    Report,
    Rule,
    RulePack,
    Scan,
    User,
)
from appready_api.db.session import tenant_session
from appready_api.enums import (
    CheckResultEnum,
    ConfidenceEnum,
    FindingStatusEnum,
    JobStatusEnum,
    PlatformEnum,
    RoleEnum,
    RulePlatformEnum,
    RuleTypeEnum,
    ScanStatusEnum,
    SeverityEnum,
)
from appready_api.errors import ProblemDetailError
from appready_api.observability import METRICS
from appready_api.orchestrator import validate_status_change
from appready_api.readiness import evaluate_readiness
from appready_api.reports import (
    ReportSnapshot,
    build_summary_counts,
    render_report_html,
    render_report_json,
    render_report_pdf_bytes,
)
from appready_api.schemas import (
    AuditEventOut,
    CheckResultOut,
    CompareOut,
    DeclarationOut,
    DeclarationUpsertRequest,
    FindingOut,
    FindingStatusPatchRequest,
    OrgSettingsOut,
    OrgSettingsPatchRequest,
    PlatformStatusOut,
    ReadinessStatusResponse,
    ReportCreateRequest,
    ReportOut,
    RuleMetadataOut,
    ScanOut,
    ScanStartRequest,
    ScanStartResponse,
)
from appready_worker.av import AvEngineError, ClamAvTcpScanner

router = APIRouter(prefix="/api/v1")


def _session_factory(request: Request) -> async_sessionmaker[AsyncSession]:
    factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
    return factory


async def _require_user_and_role(
    request: Request,
    org_id: uuid.UUID,
    principal: AuthenticatedPrincipal,
    permission: Permission,
) -> User:
    factory = _session_factory(request)
    async with factory() as session, session.begin():
        user = (
            await session.execute(select(User).where(User.oidc_subject == principal.subject))
        ).scalar_one_or_none()
        if user is None:
            raise ProblemDetailError(
                status_code=401,
                code="auth.unauthorized",
                title="User not provisioned",
                detail="Call /api/v1/me first.",
            )

    denied = False
    role_val: RoleEnum | None = None
    async with tenant_session(factory, org_id) as session:
        from appready_api.db.models import Membership

        membership = (
            await session.execute(
                select(Membership).where(
                    Membership.org_id == org_id,
                    Membership.user_id == user.id,
                )
            )
        ).scalar_one_or_none()
        if membership is None:
            await record_audit_event(
                session,
                org_id=org_id,
                actor_id=user.id,
                action="authz.denied",
                target=f"org:{org_id}",
            )
            denied = True
        else:
            role_val = RoleEnum(membership.role)

    if denied or role_val is None:
        raise ProblemDetailError(
            status_code=404,
            code="authz.not_found",
            title="Resource not found",
            detail="The requested resource was not found.",
        )
    require_permission(role_val, permission)
    return user


async def _compute_readiness(request: Request) -> ReadinessStatusResponse:
    factory = _session_factory(request)
    db_ok = False
    rulepack_ok = False
    sandbox_ok = False
    and_status = "DOWN"
    and_at: datetime | None = None
    ios_status = "DOWN"
    ios_at: datetime | None = None
    try:
        async with factory() as session:
            pack = (await session.execute(select(RulePack).limit(1))).scalar_one_or_none()
            db_ok = True
            rulepack_ok = pack is not None
            rows = (await session.execute(select(EngineHealth))).scalars().all()
            for r in rows:
                if r.engine == "sandbox-egress":
                    sandbox_ok = r.status == "PASS"
                elif r.platform == PlatformEnum.ANDROID.value:
                    and_status = r.status
                    and_at = r.last_canary_at
                elif r.platform == PlatformEnum.IOS.value:
                    ios_status = r.status
                    ios_at = r.last_canary_at
    except Exception:
        db_ok = False

    settings = request.app.state.settings
    av_ok = False
    try:
        ClamAvTcpScanner(host=settings.av_host, port=settings.av_port).ping()
        av_ok = True
    except AvEngineError:
        av_ok = False

    rep = evaluate_readiness(
        db_ok=db_ok,
        storage_ok=db_ok,
        sandbox_ok=sandbox_ok,
        av_ok=av_ok,
        rulepack_ok=rulepack_ok,
        android_canary_status=and_status,
        android_canary_at=and_at,
        ios_canary_status=ios_status,
        ios_canary_at=ios_at,
    )
    return ReadinessStatusResponse(
        ready=rep.ready,
        rulepack_loaded=rep.rulepack_loaded,
        platforms=[
            PlatformStatusOut(platform=p, available=h.available, reason=h.reason)
            for p, h in rep.platforms.items()
        ],
        failing_components=list(rep.failing_components),
    )


@router.get("/status", response_model=ReadinessStatusResponse, tags=["ops"])
async def public_status(request: Request) -> ReadinessStatusResponse:
    return await _compute_readiness(request)


@router.get("/health/ready", response_model=ReadinessStatusResponse, tags=["ops"])
async def health_ready(request: Request) -> JSONResponse:
    status = await _compute_readiness(request)
    code = 200 if status.ready else 503
    return JSONResponse(status_code=code, content=status.model_dump(mode="json"))


@router.get(
    "/projects/{project_id}/declarations",
    response_model=list[DeclarationOut],
    tags=["declarations"],
)
async def list_declarations(
    request: Request,
    project_id: uuid.UUID,
    org_id: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> list[DeclarationOut]:
    await _require_user_and_role(request, org_id, principal, Permission.VIEW_FINDINGS_AND_REPORTS)
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        proj = (
            await session.execute(select(Project).where(Project.id == project_id))
        ).scalar_one_or_none()
        if proj is None:
            raise ProblemDetailError(
                status_code=404,
                code="authz.not_found",
                title="Resource not found",
                detail="Project not found.",
            )
        rows = (
            (
                await session.execute(
                    select(DeclarationSet)
                    .where(DeclarationSet.project_id == project_id)
                    .order_by(DeclarationSet.version.desc())
                )
            )
            .scalars()
            .all()
        )
        return [
            DeclarationOut(
                id=d.id,
                project_id=d.project_id,
                version=d.version,
                privacy_policy_url=d.privacy_policy_url,
                form_factor=d.form_factor,
                created_at=d.created_at,
            )
            for d in rows
        ]


@router.put(
    "/projects/{project_id}/declarations",
    response_model=DeclarationOut,
    tags=["declarations"],
)
async def upsert_declarations(
    request: Request,
    project_id: uuid.UUID,
    body: DeclarationUpsertRequest,
    org_id: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> DeclarationOut:
    user = await _require_user_and_role(request, org_id, principal, Permission.BUILD_UPLOAD_OR_SCAN)
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        proj = (
            await session.execute(select(Project).where(Project.id == project_id))
        ).scalar_one_or_none()
        if proj is None:
            raise ProblemDetailError(
                status_code=404,
                code="authz.not_found",
                title="Resource not found",
                detail="Project not found.",
            )
        latest = (
            await session.execute(
                select(DeclarationSet)
                .where(DeclarationSet.project_id == project_id)
                .order_by(DeclarationSet.version.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        next_ver = (latest.version + 1) if latest is not None else 1
        decl = DeclarationSet(
            id=uuid.uuid4(),
            org_id=org_id,
            project_id=project_id,
            version=next_ver,
            questionnaire=body.questionnaire,
            privacy_policy_url=body.privacy_policy_url,
            data_safety=body.data_safety,
            listing=body.listing,
            form_factor=body.form_factor,
        )
        session.add(decl)
        await session.flush()
        await record_audit_event(
            session,
            org_id=org_id,
            actor_id=user.id,
            action="declarations.updated",
            target=f"project:{project_id}",
        )
        return DeclarationOut(
            id=decl.id,
            project_id=decl.project_id,
            version=decl.version,
            privacy_policy_url=decl.privacy_policy_url,
            form_factor=decl.form_factor,
            created_at=decl.created_at,
        )


@router.post(
    "/builds/{build_id}/scans",
    response_model=ScanStartResponse,
    status_code=201,
    tags=["scans"],
)
async def start_scan(
    request: Request,
    build_id: uuid.UUID,
    body: ScanStartRequest,
    org_id: Annotated[uuid.UUID, Query()],
    dry_run: Annotated[bool, Query()] = False,
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> ScanStartResponse:
    user = await _require_user_and_role(request, org_id, principal, Permission.BUILD_UPLOAD_OR_SCAN)
    readiness = await _compute_readiness(request)
    if dry_run:
        return ScanStartResponse(dry_run=True, preconditions=[])

    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        build = (
            await session.execute(select(Build).where(Build.id == build_id))
        ).scalar_one_or_none()
        if build is None:
            raise ProblemDetailError(
                status_code=404,
                code="authz.not_found",
                title="Resource not found",
                detail="Build not found.",
            )
        plat = PlatformEnum(build.platform)
        plat_health = next((p for p in readiness.platforms if p.platform is plat), None)
        if not readiness.rulepack_loaded or plat_health is None or not plat_health.available:
            METRICS.inc("appready_canary_failures_total", f'platform="{plat.value}"')
            raise ProblemDetailError(
                status_code=503,
                code="scan.engine_unavailable",
                title="Scanning paused",
                detail=f"{plat.value} scanning is paused while we verify our engine.",
            )
        max_concurrent = int(os.environ.get("APPREADY_QUOTA_CONCURRENT_SCANS", "5"))
        active_scans = (
            await session.execute(
                select(func.count())
                .select_from(Scan)
                .where(
                    Scan.org_id == org_id,
                    Scan.status.in_(
                        [
                            ScanStatusEnum.QUEUED.value,
                            ScanStatusEnum.VALIDATING.value,
                            ScanStatusEnum.RUNNING.value,
                        ]
                    ),
                )
            )
        ).scalar_one()
        if active_scans >= max_concurrent:
            raise ProblemDetailError(
                status_code=429,
                code="quota.concurrent_scans_exceeded",
                title="Concurrent scan quota exceeded",
                detail=f"Organisation concurrent scan quota ({max_concurrent}) reached.",
            )
        pack = (await session.execute(select(RulePack).limit(1))).scalar_one()
        scan = Scan(
            id=uuid.uuid4(),
            org_id=org_id,
            build_id=build.id,
            status=ScanStatusEnum.QUEUED.value,
            rule_pack_id=pack.id,
            engine_versions={"own": "1.0.0"},
            canary_snapshot={"status": "PASS"},
            declaration_set_id=body.declaration_set_id,
        )
        session.add(scan)
        await session.flush()
        session.add(
            JobQueue(
                id=uuid.uuid4(),
                org_id=org_id,
                job_type="scan",
                payload={
                    "scan_id": str(scan.id),
                    "build_id": str(build.id),
                    "object_key": build.object_key,
                    "platform": build.platform,
                    "artifact_type": build.artifact_type,
                },
                status=JobStatusEnum.QUEUED.value,
            )
        )
        await record_audit_event(
            session,
            org_id=org_id,
            actor_id=user.id,
            action="scan.started",
            target=f"scan:{scan.id}",
        )
        return ScanStartResponse(scan_id=scan.id, status=ScanStatusEnum.QUEUED, dry_run=False)


@router.get("/projects/{project_id}/scans", response_model=list[ScanOut], tags=["scans"])
async def list_project_scans(
    request: Request,
    project_id: uuid.UUID,
    org_id: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> list[ScanOut]:
    await _require_user_and_role(request, org_id, principal, Permission.VIEW_FINDINGS_AND_REPORTS)
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        rows = (
            (
                await session.execute(
                    select(Scan)
                    .join(Build, Scan.build_id == Build.id)
                    .where(Build.project_id == project_id)
                    .order_by(Scan.started_at.desc())
                )
            )
            .scalars()
            .all()
        )
        return [
            ScanOut(
                id=s.id,
                build_id=s.build_id,
                status=ScanStatusEnum(s.status),
                rule_pack_id=s.rule_pack_id,
                engine_versions={str(k): str(v) for k, v in s.engine_versions.items()},
                canary_snapshot={str(k): str(v) for k, v in s.canary_snapshot.items()},
                started_at=s.started_at,
                finished_at=s.finished_at,
            )
            for s in rows
        ]


@router.get("/scans/{scan_id}", response_model=ScanOut, tags=["scans"])
async def get_scan(
    request: Request,
    scan_id: uuid.UUID,
    org_id: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> ScanOut:
    await _require_user_and_role(request, org_id, principal, Permission.VIEW_FINDINGS_AND_REPORTS)
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        s = (await session.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        if s is None:
            raise ProblemDetailError(
                status_code=404,
                code="authz.not_found",
                title="Resource not found",
                detail="Scan not found.",
            )
        return ScanOut(
            id=s.id,
            build_id=s.build_id,
            status=ScanStatusEnum(s.status),
            rule_pack_id=s.rule_pack_id,
            engine_versions={str(k): str(v) for k, v in s.engine_versions.items()},
            canary_snapshot={str(k): str(v) for k, v in s.canary_snapshot.items()},
            started_at=s.started_at,
            finished_at=s.finished_at,
        )


@router.get("/scans/{scan_id}/checks", response_model=list[CheckResultOut], tags=["scans"])
async def list_scan_checks(
    request: Request,
    scan_id: uuid.UUID,
    org_id: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> list[CheckResultOut]:
    await _require_user_and_role(request, org_id, principal, Permission.VIEW_FINDINGS_AND_REPORTS)
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        rows = (
            (
                await session.execute(
                    select(CheckResult)
                    .where(CheckResult.scan_id == scan_id)
                    .order_by(CheckResult.rule_id)
                )
            )
            .scalars()
            .all()
        )
        return [
            CheckResultOut(
                id=r.id,
                rule_id=r.rule_id,
                rule_version=r.rule_version,
                result=CheckResultEnum(r.result),
                reason_code=r.reason_code,
                error_code=r.error_code,
                applicable_condition=r.applicable_condition,
            )
            for r in rows
        ]


@router.post("/scans/{scan_id}/cancel", response_model=ScanOut, tags=["scans"])
async def cancel_scan(
    request: Request,
    scan_id: uuid.UUID,
    org_id: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> ScanOut:
    user = await _require_user_and_role(request, org_id, principal, Permission.BUILD_UPLOAD_OR_SCAN)
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        s = (await session.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        if s is None:
            raise ProblemDetailError(
                status_code=404,
                code="authz.not_found",
                title="Resource not found",
                detail="Scan not found.",
            )
        s.status = ScanStatusEnum.CANCELLED.value
        s.finished_at = datetime.now(UTC)
        await record_audit_event(
            session, org_id=org_id, actor_id=user.id, action="scan.cancelled", target=f"scan:{s.id}"
        )
        return ScanOut(
            id=s.id,
            build_id=s.build_id,
            status=ScanStatusEnum(s.status),
            rule_pack_id=s.rule_pack_id,
            engine_versions={str(k): str(v) for k, v in s.engine_versions.items()},
            canary_snapshot={str(k): str(v) for k, v in s.canary_snapshot.items()},
            started_at=s.started_at,
            finished_at=s.finished_at,
        )


@router.get("/projects/{project_id}/findings", response_model=list[FindingOut], tags=["findings"])
async def list_findings(
    request: Request,
    project_id: uuid.UUID,
    org_id: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> list[FindingOut]:
    await _require_user_and_role(request, org_id, principal, Permission.VIEW_FINDINGS_AND_REPORTS)
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        rows = (
            await session.execute(
                select(Finding, FindingOccurrence)
                .outerjoin(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
                .where(Finding.project_id == project_id)
            )
        ).all()
        by_id: dict[uuid.UUID, FindingOut] = {}
        for f, occ in rows:
            by_id[f.id] = FindingOut(
                id=f.id,
                project_id=f.project_id,
                fingerprint=f.fingerprint,
                rule_id=f.rule_id,
                platform=PlatformEnum(f.platform),
                category=f.category,
                current_status=FindingStatusEnum(f.current_status),
                severity=SeverityEnum(occ.severity) if occ else None,
                confidence=ConfidenceEnum(occ.confidence) if occ else None,
                summary=occ.summary if occ else None,
            )
        return list(by_id.values())


@router.patch("/findings/{finding_id}/status", response_model=FindingOut, tags=["findings"])
async def update_finding_status(
    request: Request,
    finding_id: uuid.UUID,
    body: FindingStatusPatchRequest,
    org_id: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> FindingOut:
    user = await _require_user_and_role(
        request, org_id, principal, Permission.FINDING_CHANGE_STATUS
    )
    try:
        validate_status_change(body.status, body.reason)
    except ValueError as exc:
        raise ProblemDetailError(
            status_code=422,
            code="finding.reason_required",
            title="Reason required",
            detail=str(exc),
        ) from exc

    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        f = (
            await session.execute(select(Finding).where(Finding.id == finding_id))
        ).scalar_one_or_none()
        if f is None:
            raise ProblemDetailError(
                status_code=404,
                code="authz.not_found",
                title="Resource not found",
                detail="Finding not found.",
            )
        prev = f.current_status
        f.current_status = body.status.value
        session.add(
            FindingStatusEvent(
                id=uuid.uuid4(),
                org_id=org_id,
                finding_id=f.id,
                from_status=prev,
                to_status=body.status.value,
                reason=body.reason,
                actor_id=user.id,
            )
        )
        await record_audit_event(
            session,
            org_id=org_id,
            actor_id=user.id,
            action="finding.status_changed",
            target=f"finding:{f.id}",
        )
        return FindingOut(
            id=f.id,
            project_id=f.project_id,
            fingerprint=f.fingerprint,
            rule_id=f.rule_id,
            platform=PlatformEnum(f.platform),
            category=f.category,
            current_status=FindingStatusEnum(f.current_status),
        )


@router.post("/findings/{finding_id}/ai-explanation", tags=["findings"])
async def get_ai_explanation(
    request: Request,
    finding_id: uuid.UUID,
    org_id: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> dict[str, object]:
    await _require_user_and_role(request, org_id, principal, Permission.VIEW_FINDINGS_AND_REPORTS)
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        f = (
            await session.execute(select(Finding).where(Finding.id == finding_id))
        ).scalar_one_or_none()
        if f is None:
            raise ProblemDetailError(
                status_code=404,
                code="authz.not_found",
                title="Resource not found",
                detail="Finding not found.",
            )
        org_cfg = (
            await session.execute(select(OrgSettings).where(OrgSettings.org_id == org_id))
        ).scalar_one()
        occ = (
            await session.execute(
                select(FindingOccurrence).where(FindingOccurrence.finding_id == f.id).limit(1)
            )
        ).scalar_one_or_none()
        steps = (
            list(occ.remediation.get("steps", []))
            if occ and isinstance(occ.remediation, dict)
            else ["Review rule documentation and re-scan."]
        )
        dto = AiFindingInput(
            rule_id=f.rule_id,
            title=f.rule_id,
            sanitized_evidence_summary=(occ.summary if occ else f.rule_id)[:500],
            allowed_source_ids=["rule-catalog-primary"],
        )
        res = await request_ai_explanation(
            dto=dto,
            curated_remediation=steps,
            org_ai_enabled=org_cfg.ai_explanation_enabled,
            provider=None,
        )
        return {
            "status": res.status,
            "reason": res.reason,
            "curated_remediation": res.curated_remediation,
            "ai_output": res.ai_output.model_dump(mode="json") if res.ai_output else None,
        }


@router.post(
    "/scans/{scan_id}/reports", response_model=ReportOut, status_code=201, tags=["reports"]
)
async def create_report(
    request: Request,
    scan_id: uuid.UUID,
    body: ReportCreateRequest,
    org_id: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> ReportOut:
    user = await _require_user_and_role(
        request, org_id, principal, Permission.VIEW_FINDINGS_AND_REPORTS
    )
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        s = (await session.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        if s is None:
            raise ProblemDetailError(
                status_code=404,
                code="authz.not_found",
                title="Resource not found",
                detail="Scan not found.",
            )
        build = (await session.execute(select(Build).where(Build.id == s.build_id))).scalar_one()
        proj = (
            await session.execute(select(Project).where(Project.id == build.project_id))
        ).scalar_one()
        checks = (
            (await session.execute(select(CheckResult).where(CheckResult.scan_id == scan_id)))
            .scalars()
            .all()
        )
        counts = build_summary_counts([(CheckResultEnum(c.result), None) for c in checks])
        snap = ReportSnapshot(
            project_name=proj.name,
            build_sha256=build.sha256,
            platform=build.platform,
            artifact_type=build.artifact_type,
            scan_status=ScanStatusEnum(s.status),
            rule_pack_version=str(s.rule_pack_id),
            engine_versions={str(k): str(v) for k, v in s.engine_versions.items()},
            canary_status=str(s.canary_snapshot.get("status", "UNKNOWN")),
            counts=counts,
            findings=[],
        )
        if body.format == "JSON":
            raw_bytes = render_report_json(snap).encode("utf-8")
            preview: str | None = raw_bytes.decode("utf-8")
        elif body.format == "HTML":
            raw_bytes = render_report_html(snap).encode("utf-8")
            preview = raw_bytes.decode("utf-8")
        else:
            raw_bytes = render_report_pdf_bytes(snap)
            preview = None

        checksum = hashlib.sha256(raw_bytes).hexdigest()
        rep = Report(
            id=uuid.uuid4(),
            org_id=org_id,
            scan_id=scan_id,
            format=body.format,
            object_key=f"{org_id}/reports/{scan_id}/{body.format.lower()}",
            checksum=checksum,
        )
        session.add(rep)
        await session.flush()
        await record_audit_event(
            session,
            org_id=org_id,
            actor_id=user.id,
            action="report.created",
            target=f"report:{rep.id}",
        )
        return ReportOut(
            id=rep.id,
            scan_id=rep.scan_id,
            format=rep.format,
            checksum=rep.checksum,
            created_at=rep.created_at,
            content_preview=preview,
        )


@router.get("/projects/{project_id}/compare", response_model=CompareOut, tags=["compare"])
async def compare_project_scans(
    request: Request,
    project_id: uuid.UUID,
    org_id: Annotated[uuid.UUID, Query()],
    base: Annotated[uuid.UUID, Query()],
    head: Annotated[uuid.UUID, Query()],
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> CompareOut:
    await _require_user_and_role(request, org_id, principal, Permission.VIEW_FINDINGS_AND_REPORTS)
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        base_scan = (
            await session.execute(select(Scan).where(Scan.id == base))
        ).scalar_one_or_none()
        head_scan = (
            await session.execute(select(Scan).where(Scan.id == head))
        ).scalar_one_or_none()
        if base_scan is None or head_scan is None:
            raise ProblemDetailError(
                status_code=404,
                code="authz.not_found",
                title="Resource not found",
                detail="One or both scans not found.",
            )

        async def _load_refs(scan_id: uuid.UUID) -> list[FindingRef]:
            rows = (
                await session.execute(
                    select(Finding, FindingOccurrence)
                    .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
                    .where(
                        Finding.project_id == project_id,
                        FindingOccurrence.scan_id == scan_id,
                    )
                )
            ).all()
            return [
                FindingRef(
                    fingerprint=f.fingerprint,
                    rule_id=f.rule_id,
                    severity=SeverityEnum(occ.severity),
                    title=occ.summary,
                )
                for f, occ in rows
            ]

        cmp = compare_scans(
            base_findings=await _load_refs(base),
            head_findings=await _load_refs(head),
            base_rule_pack_version=str(base_scan.rule_pack_id),
            head_rule_pack_version=str(head_scan.rule_pack_id),
        )
        return CompareOut(
            new_count=len(cmp.new_findings),
            resolved_count=len(cmp.resolved_findings),
            persistent_count=len(cmp.persistent_findings),
            changed_severity_count=len(cmp.changed_severity),
            rule_pack_changed=cmp.rule_pack_changed,
            rule_pack_notice=cmp.rule_pack_notice,
        )


@router.get("/rules", response_model=list[RuleMetadataOut], tags=["rules"])
async def list_rules(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> list[RuleMetadataOut]:
    factory = _session_factory(request)
    today = datetime.now(UTC).date()
    async with factory() as session:
        rows = (await session.execute(select(Rule).order_by(Rule.id))).scalars().all()
        return [
            RuleMetadataOut(
                id=r.id,
                version=r.version,
                title=r.evaluator_id,
                type=RuleTypeEnum(r.type),
                platform=RulePlatformEnum(r.platform),
                status=r.status,
                severity_default=SeverityEnum(r.severity_default),
                effective_from=r.effective_from.isoformat() if r.effective_from else None,
                last_verified_at=r.last_verified_at.isoformat(),
                stale=(today - r.last_verified_at).days > 90,
            )
            for r in rows
        ]


@router.get("/orgs/{org_id}/settings", response_model=OrgSettingsOut, tags=["orgs"])
async def get_org_settings(
    request: Request,
    org_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> OrgSettingsOut:
    await _require_user_and_role(
        request, org_id, principal, Permission.MANAGE_ORG_SETTINGS_AND_MEMBERS
    )
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        s = (
            await session.execute(select(OrgSettings).where(OrgSettings.org_id == org_id))
        ).scalar_one()
        return OrgSettingsOut(
            org_id=s.org_id,
            artifact_retention_days=s.artifact_retention_days,
            osv_lookup_enabled=s.osv_lookup_enabled,
            ai_explanation_enabled=s.ai_explanation_enabled,
            telemetry_enabled=s.telemetry_enabled,
        )


@router.patch("/orgs/{org_id}/settings", response_model=OrgSettingsOut, tags=["orgs"])
async def patch_org_settings(
    request: Request,
    org_id: uuid.UUID,
    body: OrgSettingsPatchRequest,
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> OrgSettingsOut:
    user = await _require_user_and_role(
        request, org_id, principal, Permission.MANAGE_ORG_SETTINGS_AND_MEMBERS
    )
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        s = (
            await session.execute(select(OrgSettings).where(OrgSettings.org_id == org_id))
        ).scalar_one()
        if body.artifact_retention_days is not None:
            s.artifact_retention_days = body.artifact_retention_days
        if body.osv_lookup_enabled is not None:
            s.osv_lookup_enabled = body.osv_lookup_enabled
        if body.ai_explanation_enabled is not None:
            s.ai_explanation_enabled = body.ai_explanation_enabled
        if body.telemetry_enabled is not None:
            s.telemetry_enabled = body.telemetry_enabled
        await record_audit_event(
            session,
            org_id=org_id,
            actor_id=user.id,
            action="org.settings_updated",
            target=f"org:{org_id}",
        )
        return OrgSettingsOut(
            org_id=s.org_id,
            artifact_retention_days=s.artifact_retention_days,
            osv_lookup_enabled=s.osv_lookup_enabled,
            ai_explanation_enabled=s.ai_explanation_enabled,
            telemetry_enabled=s.telemetry_enabled,
        )


@router.get("/orgs/{org_id}/audit", response_model=list[AuditEventOut], tags=["orgs"])
async def list_audit_events(
    request: Request,
    org_id: uuid.UUID,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    principal: AuthenticatedPrincipal = Depends(_get_principal),  # noqa: B008
) -> list[AuditEventOut]:
    await _require_user_and_role(
        request, org_id, principal, Permission.MANAGE_ORG_SETTINGS_AND_MEMBERS
    )
    factory = _session_factory(request)
    async with tenant_session(factory, org_id) as session:
        rows = (
            (await session.execute(select(AuditEvent).order_by(AuditEvent.at.desc()).limit(limit)))
            .scalars()
            .all()
        )
        return [
            AuditEventOut(
                id=e.id,
                actor_id=e.actor_id,
                action=e.action,
                target=e.target,
                at=e.at,
            )
            for e in rows
        ]
