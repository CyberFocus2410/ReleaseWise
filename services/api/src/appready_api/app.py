"""FastAPI application factory for AppReady AI (architecture.md §6, FR-AUTH, FR-PRJ)."""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Cookie, Depends, FastAPI, Header, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from appready_api.audit import record_audit_event
from appready_api.auth.oidc import AuthenticatedPrincipal, OIDCVerifier
from appready_api.auth.rbac import Permission, require_permission
from appready_api.config import Settings
from appready_api.db.models import (
    Build,
    JobQueue,
    Membership,
    Organization,
    OrgSettings,
    Project,
    Scan,
    User,
)
from appready_api.db.session import make_engine, make_session_factory, tenant_session
from appready_api.enums import (
    ArtifactTypeEnum,
    BuildStatusEnum,
    JobStatusEnum,
    PlatformEnum,
    RoleEnum,
    ScanStatusEnum,
)
from appready_api.errors import ProblemDetailError, problem_detail_handler
from appready_api.observability import (
    METRICS,
    RATE_LIMITER,
    evaluate_alerts,
    evaluate_db_alerts,
)
from appready_api.routes_scans import router as scans_router
from appready_api.schemas import (
    BuildListResponse,
    BuildOut,
    LiveHealthResponse,
    MeResponse,
    OrgMembershipOut,
    ProjectCreateRequest,
    ProjectDeleteRequest,
    ProjectListResponse,
    ProjectOut,
    ProjectUpdateRequest,
    UploadSessionRequest,
    UploadSessionResponse,
)
from appready_api.storage import StorageClient


def _extract_bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise ProblemDetailError(
            status_code=401,
            code="auth.unauthorized",
            title="Authentication required",
            detail="Missing or malformed Bearer authorization header.",
        )
    return authorization.removeprefix("Bearer ").strip()


def _to_project_out(proj: Project) -> ProjectOut:
    return ProjectOut(
        id=proj.id,
        org_id=proj.org_id,
        name=proj.name,
        platforms=[PlatformEnum(p) for p in proj.platforms],
        framework=proj.framework,
        category=proj.category,
        release_context=proj.release_context,
        archived_at=proj.archived_at,
        created_at=proj.created_at,
    )


def create_app(
    settings: Settings | None = None,
    *,
    verifier: OIDCVerifier | None = None,
) -> FastAPI:
    """Create the FastAPI application. Refuses to boot if settings are missing (NF-5)."""
    resolved_settings = settings if settings is not None else Settings()  # type: ignore[call-arg]
    resolved_verifier = verifier or OIDCVerifier(
        issuer=resolved_settings.oidc_issuer,
        audience=resolved_settings.oidc_audience,
        jwks_url=resolved_settings.oidc_jwks_url,
        app_env=resolved_settings.app_env,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine: AsyncEngine = make_engine(resolved_settings.database_url)
        app.state.db_engine = engine
        app.state.session_factory = make_session_factory(engine)
        try:
            yield
        finally:
            await engine.dispose()

    app = FastAPI(title="AppReady AI API", version="0.1.0", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_headers_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-site"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
        )
        return resp

    app.add_exception_handler(ProblemDetailError, problem_detail_handler)
    app.include_router(scans_router)
    app.state.settings = resolved_settings
    app.state.oidc_verifier = resolved_verifier
    app.state.storage = StorageClient(
        endpoint_url=resolved_settings.storage_endpoint,
        public_endpoint_url=resolved_settings.storage_public_endpoint,
        access_key=resolved_settings.storage_access_key,
        secret_key=resolved_settings.storage_secret_key,
    )

    def _session_factory(request: Request) -> async_sessionmaker[AsyncSession]:
        factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
        return factory

    async def get_principal(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        appready_session: Annotated[str | None, Cookie()] = None,
        appready_csrf: Annotated[str | None, Cookie()] = None,
        x_csrf_token: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
    ) -> AuthenticatedPrincipal:
        if authorization and authorization.startswith("Bearer "):
            token = _extract_bearer(authorization)
        elif appready_session:
            if request.method in ("POST", "PUT", "PATCH", "DELETE") and (
                not appready_csrf or not x_csrf_token or appready_csrf != x_csrf_token
            ):
                raise ProblemDetailError(
                    status_code=403,
                    code="auth.csrf_invalid",
                    title="CSRF validation failed",
                    detail="Missing or invalid X-CSRF-Token for cookie session.",
                )
            token = appready_session
        else:
            raise ProblemDetailError(
                status_code=401,
                code="auth.unauthorized",
                title="Authentication required",
                detail="Missing Bearer token or session cookie.",
            )
        oidc: OIDCVerifier = request.app.state.oidc_verifier
        return await oidc.verify_token(token)

    async def get_or_provision_user(
        session: AsyncSession,
        principal: AuthenticatedPrincipal,
    ) -> User:
        stmt = select(User).where(User.oidc_subject == principal.subject)
        user = (await session.execute(stmt)).scalar_one_or_none()
        if user is not None:
            return user

        # FR-AUTH-003: auto-create personal organisation on first sign-in
        user = User(id=uuid.uuid4(), email=principal.email, oidc_subject=principal.subject)
        org = Organization(id=uuid.uuid4(), name=f"{principal.email.split('@')[0]}'s Org")
        session.add_all([user, org])
        await session.flush()

        # Bind app.org_id so RLS WITH CHECK passes for Membership & OrgSettings
        await session.execute(
            text("SELECT set_config('app.org_id', :org_id, true)"),
            {"org_id": str(org.id)},
        )

        membership = Membership(
            id=uuid.uuid4(),
            org_id=org.id,
            user_id=user.id,
            role=RoleEnum.OWNER.value,
        )
        org_settings = OrgSettings(org_id=org.id)
        session.add_all([membership, org_settings])
        await session.flush()
        return user

    async def require_org_role(
        request: Request,
        org_id: uuid.UUID,
        user: User,
        permission: Permission,
    ) -> RoleEnum:
        factory = _session_factory(request)
        denied = False
        role_val: RoleEnum | None = None
        async with tenant_session(factory, org_id) as session:
            stmt = select(Membership).where(
                Membership.org_id == org_id,
                Membership.user_id == user.id,
            )
            membership = (await session.execute(stmt)).scalar_one_or_none()
            if membership is None:
                # FR-AUTH-005: commit authz.denied audit event before raising 404
                await record_audit_event(
                    session,
                    org_id=org_id,
                    actor_id=user.id,
                    action="authz.denied",
                    target=f"org:{org_id}",
                    ip_address=request.client.host if request.client else None,
                    metadata={"permission": permission.value},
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
        return role_val

    @app.get("/api/v1/health/live", response_model=LiveHealthResponse, tags=["ops"])
    async def health_live() -> LiveHealthResponse:
        return LiveHealthResponse(status="ok")

    @app.get("/api/v1/metrics", tags=["ops"])
    async def get_metrics() -> PlainTextResponse:
        return PlainTextResponse(
            METRICS.render_prometheus(), media_type="text/plain; version=0.0.4"
        )

    @app.get("/api/v1/alerts", tags=["ops"])
    async def get_alerts(request: Request) -> list[dict[str, str]]:
        by_name: dict[str, dict[str, str]] = {
            a.name: {"name": a.name, "severity": a.severity, "detail": a.detail}
            for a in evaluate_alerts(METRICS)
        }
        factory = _session_factory(request)
        async with factory() as session:
            for a in await evaluate_db_alerts(session):
                by_name.setdefault(
                    a.name, {"name": a.name, "severity": a.severity, "detail": a.detail}
                )
        return list(by_name.values())

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
        if request.url.path.startswith("/api/v1/") and request.url.path not in {
            "/api/v1/health/live",
            "/api/v1/metrics",
            "/api/v1/alerts",
        }:
            limit = int(os.environ.get("APPREADY_RATE_LIMIT_PER_MIN", "300"))
            key = request.query_params.get("org_id") or (
                request.client.host if request.client else "unknown"
            )
            if not RATE_LIMITER.allow(key, limit=limit, window_seconds=60.0):
                METRICS.inc("appready_rate_limited_total")
                return JSONResponse(
                    status_code=429,
                    headers={
                        "Retry-After": "60",
                        "X-RateLimit-Limit": str(limit),
                        "X-RateLimit-Remaining": "0",
                    },
                    content={
                        "type": "https://appready.invalid/problems/rate_limit.exceeded",
                        "title": "Rate limit exceeded",
                        "status": 429,
                        "detail": f"Rate limit of {limit} requests/minute exceeded.",
                        "code": "rate_limit.exceeded",
                    },
                )
            resp = await call_next(request)
            resp.headers["X-RateLimit-Limit"] = str(limit)
            resp.headers["X-RateLimit-Remaining"] = str(
                RATE_LIMITER.remaining(key, limit=limit, window_seconds=60.0)
            )
            return resp
        return await call_next(request)

    @app.post("/api/v1/auth/session", status_code=204, tags=["auth"])
    async def create_cookie_session(
        request: Request,
        response: Response,
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        token = _extract_bearer(authorization)
        oidc: OIDCVerifier = request.app.state.oidc_verifier
        await oidc.verify_token(token)
        is_prod = resolved_settings.app_env == "production"
        csrf_val = uuid.uuid4().hex
        response.set_cookie(
            key="appready_session",
            value=token,
            httponly=True,
            secure=is_prod,
            samesite="lax",
            path="/",
        )
        response.set_cookie(
            key="appready_csrf",
            value=csrf_val,
            httponly=False,
            secure=is_prod,
            samesite="lax",
            path="/",
        )

    @app.post("/api/v1/auth/logout", status_code=204, tags=["auth"])
    async def clear_cookie_session(response: Response) -> None:
        response.delete_cookie("appready_session", path="/")
        response.delete_cookie("appready_csrf", path="/")

    @app.get("/api/v1/me", response_model=MeResponse, tags=["auth"])
    async def get_me(
        request: Request,
        principal: AuthenticatedPrincipal = Depends(get_principal),  # noqa: B008
    ) -> MeResponse:
        factory = _session_factory(request)
        async with factory() as session, session.begin():
            user = await get_or_provision_user(session, principal)
            await session.execute(
                text("SELECT set_config('app.user_id', :uid, true)"),
                {"uid": str(user.id)},
            )
            stmt = (
                select(Membership, Organization)
                .join(Organization, Membership.org_id == Organization.id)
                .where(Membership.user_id == user.id)
            )
            rows = (await session.execute(stmt)).all()
            orgs = [
                OrgMembershipOut(
                    org_id=org.id,
                    org_name=org.name,
                    role=RoleEnum(m.role),
                )
                for m, org in rows
            ]
            return MeResponse(
                user_id=user.id,
                email=user.email,
                mfa_enabled=user.mfa_enabled,
                organizations=orgs,
            )

    @app.get(
        "/api/v1/orgs/{org_id}/projects",
        response_model=ProjectListResponse,
        tags=["projects"],
    )
    async def list_projects(
        request: Request,
        org_id: uuid.UUID,
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
        cursor: Annotated[uuid.UUID | None, Query()] = None,
        principal: AuthenticatedPrincipal = Depends(get_principal),  # noqa: B008
    ) -> ProjectListResponse:
        factory = _session_factory(request)
        async with factory() as session, session.begin():
            user = await get_or_provision_user(session, principal)
        await require_org_role(request, org_id, user, Permission.VIEW_FINDINGS_AND_REPORTS)

        async with tenant_session(factory, org_id) as session:
            stmt = select(Project).order_by(Project.id).limit(limit + 1)
            if cursor is not None:
                stmt = stmt.where(Project.id > cursor)
            rows = (await session.execute(stmt)).scalars().all()
            has_more = len(rows) > limit
            items = [_to_project_out(p) for p in rows[:limit]]
            next_cursor = str(rows[limit - 1].id) if has_more and items else None
            return ProjectListResponse(items=items, next_cursor=next_cursor)

    @app.post(
        "/api/v1/orgs/{org_id}/projects",
        response_model=ProjectOut,
        status_code=201,
        tags=["projects"],
    )
    async def create_project(
        request: Request,
        org_id: uuid.UUID,
        body: ProjectCreateRequest,
        principal: AuthenticatedPrincipal = Depends(get_principal),  # noqa: B008
    ) -> ProjectOut:
        factory = _session_factory(request)
        async with factory() as session, session.begin():
            user = await get_or_provision_user(session, principal)
        await require_org_role(request, org_id, user, Permission.PROJECT_CREATE)

        async with tenant_session(factory, org_id) as session:
            project = Project(
                id=uuid.uuid4(),
                org_id=org_id,
                name=body.name,
                platforms=[p.value for p in body.platforms],
                framework=body.framework,
                category=body.category,
                release_context=body.release_context,
            )
            session.add(project)
            await session.flush()
            await record_audit_event(
                session,
                org_id=org_id,
                actor_id=user.id,
                action="project.created",
                target=f"project:{project.id}",
                ip_address=request.client.host if request.client else None,
            )
            return _to_project_out(project)

    @app.get("/api/v1/projects/{project_id}", response_model=ProjectOut, tags=["projects"])
    async def get_project(
        request: Request,
        project_id: uuid.UUID,
        org_id: Annotated[uuid.UUID, Query()],
        principal: AuthenticatedPrincipal = Depends(get_principal),  # noqa: B008
    ) -> ProjectOut:
        factory = _session_factory(request)
        async with factory() as session, session.begin():
            user = await get_or_provision_user(session, principal)
        await require_org_role(request, org_id, user, Permission.VIEW_FINDINGS_AND_REPORTS)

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
            return _to_project_out(proj)

    @app.patch("/api/v1/projects/{project_id}", response_model=ProjectOut, tags=["projects"])
    async def update_project(
        request: Request,
        project_id: uuid.UUID,
        body: ProjectUpdateRequest,
        org_id: Annotated[uuid.UUID, Query()],
        principal: AuthenticatedPrincipal = Depends(get_principal),  # noqa: B008
    ) -> ProjectOut:
        factory = _session_factory(request)
        async with factory() as session, session.begin():
            user = await get_or_provision_user(session, principal)
        await require_org_role(request, org_id, user, Permission.PROJECT_UPDATE)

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
            if body.archived is True:
                active_scan = (
                    await session.execute(
                        select(Scan.id)
                        .join(Build, Scan.build_id == Build.id)
                        .where(
                            Build.project_id == project_id,
                            Scan.status.in_(
                                [
                                    ScanStatusEnum.QUEUED.value,
                                    ScanStatusEnum.VALIDATING.value,
                                    ScanStatusEnum.RUNNING.value,
                                ]
                            ),
                        )
                        .limit(1)
                    )
                ).scalar_one_or_none()
                if active_scan is not None:
                    raise ProblemDetailError(
                        status_code=409,
                        code="project.scan_in_progress",
                        title="Scan in progress",
                        detail="Cannot archive a project while a scan is running.",
                    )
                proj.archived_at = datetime.now(UTC)
            elif body.archived is False:
                proj.archived_at = None

            if body.name is not None:
                proj.name = body.name
            if body.platforms is not None:
                if not body.platforms:
                    raise ProblemDetailError(
                        status_code=422,
                        code="project.platform_required",
                        title="Platform required",
                        detail="At least one platform must be selected.",
                    )
                proj.platforms = [p.value for p in dict.fromkeys(body.platforms)]
            if body.framework is not None:
                proj.framework = body.framework
            if body.category is not None:
                proj.category = body.category
            if body.release_context is not None:
                proj.release_context = body.release_context

            await record_audit_event(
                session,
                org_id=org_id,
                actor_id=user.id,
                action="project.updated",
                target=f"project:{proj.id}",
                ip_address=request.client.host if request.client else None,
            )
            return _to_project_out(proj)

    @app.delete("/api/v1/projects/{project_id}", status_code=204, tags=["projects"])
    async def delete_project(
        request: Request,
        project_id: uuid.UUID,
        body: ProjectDeleteRequest,
        org_id: Annotated[uuid.UUID, Query()],
        principal: AuthenticatedPrincipal = Depends(get_principal),  # noqa: B008
    ) -> None:
        factory = _session_factory(request)
        async with factory() as session, session.begin():
            user = await get_or_provision_user(session, principal)
        await require_org_role(request, org_id, user, Permission.PROJECT_DELETE)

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
            if body.confirm_name != proj.name:
                raise ProblemDetailError(
                    status_code=400,
                    code="project.confirm_name_mismatch",
                    title="Confirmation name mismatch",
                    detail="confirm_name must exactly match the project name.",
                )
            await record_audit_event(
                session,
                org_id=org_id,
                actor_id=user.id,
                action="project.deleted",
                target=f"project:{proj.id}",
                ip_address=request.client.host if request.client else None,
            )
            await session.delete(proj)

    @app.post(
        "/api/v1/projects/{project_id}/uploads",
        response_model=UploadSessionResponse,
        status_code=201,
        tags=["uploads"],
    )
    async def create_upload_session(
        request: Request,
        project_id: uuid.UUID,
        body: UploadSessionRequest,
        org_id: Annotated[uuid.UUID, Query()],
        principal: AuthenticatedPrincipal = Depends(get_principal),  # noqa: B008
    ) -> UploadSessionResponse:
        ext = body.filename.rsplit(".", 1)[-1].upper() if "." in body.filename else ""
        if ext not in {"APK", "AAB", "IPA"}:
            raise ProblemDetailError(
                status_code=400,
                code="upload.unsupported_format",
                title="Unsupported format",
                detail="AppReady supports APK, AAB and IPA files.",
            )
        artifact_type = ArtifactTypeEnum(ext)
        platform = (
            PlatformEnum.IOS if artifact_type is ArtifactTypeEnum.IPA else PlatformEnum.ANDROID
        )

        factory = _session_factory(request)
        async with factory() as session, session.begin():
            user = await get_or_provision_user(session, principal)
        await require_org_role(request, org_id, user, Permission.BUILD_UPLOAD_OR_SCAN)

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
            max_uploads_day = int(os.environ.get("APPREADY_QUOTA_UPLOADS_PER_DAY", "50"))
            day_ago = datetime.now(UTC) - timedelta(days=1)
            daily_uploads = (
                await session.execute(
                    select(func.count())
                    .select_from(Build)
                    .where(Build.org_id == org_id, Build.created_at >= day_ago)
                )
            ).scalar_one()
            if daily_uploads >= max_uploads_day:
                raise ProblemDetailError(
                    status_code=429,
                    code="quota.uploads_exceeded",
                    title="Daily upload quota exceeded",
                    detail=f"Organisation daily upload quota ({max_uploads_day}/day) reached.",
                )
            dup = (
                await session.execute(
                    select(Build.id)
                    .where(
                        Build.project_id == project_id,
                        Build.sha256 == body.sha256,
                        Build.status == BuildStatusEnum.READY.value,
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()

            build_id = uuid.uuid4()
            object_key = f"{org_id}/{project_id}/{build_id}/{body.filename}"
            build = Build(
                id=build_id,
                org_id=org_id,
                project_id=project_id,
                platform=platform.value,
                artifact_type=artifact_type.value,
                sha256=body.sha256,
                size_bytes=body.size_bytes,
                status=BuildStatusEnum.UPLOADING.value,
                object_key=object_key,
            )
            session.add(build)
            await session.flush()
            storage: StorageClient = request.app.state.storage
            url = storage.create_presigned_upload_url(object_key=object_key)
            await record_audit_event(
                session,
                org_id=org_id,
                actor_id=user.id,
                action="upload.session_created",
                target=f"build:{build_id}",
                ip_address=request.client.host if request.client else None,
            )
            return UploadSessionResponse(
                build_id=build_id,
                object_key=object_key,
                presigned_put_url=url,
                duplicate_build_id=dup,
            )

    @app.post(
        "/api/v1/uploads/{build_id}/complete",
        response_model=BuildOut,
        tags=["uploads"],
    )
    async def complete_upload(
        request: Request,
        build_id: uuid.UUID,
        org_id: Annotated[uuid.UUID, Query()],
        principal: AuthenticatedPrincipal = Depends(get_principal),  # noqa: B008
    ) -> BuildOut:
        factory = _session_factory(request)
        async with factory() as session, session.begin():
            user = await get_or_provision_user(session, principal)
        await require_org_role(request, org_id, user, Permission.BUILD_UPLOAD_OR_SCAN)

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
            build.status = BuildStatusEnum.VALIDATING.value
            job = JobQueue(
                id=uuid.uuid4(),
                org_id=org_id,
                job_type="intake",
                payload={"build_id": str(build.id), "object_key": build.object_key},
                status=JobStatusEnum.QUEUED.value,
            )
            session.add(job)
            await record_audit_event(
                session,
                org_id=org_id,
                actor_id=user.id,
                action="upload.completed",
                target=f"build:{build.id}",
                ip_address=request.client.host if request.client else None,
            )
            return BuildOut(
                id=build.id,
                project_id=build.project_id,
                platform=PlatformEnum(build.platform),
                artifact_type=ArtifactTypeEnum(build.artifact_type),
                sha256=build.sha256,
                size_bytes=build.size_bytes,
                status=BuildStatusEnum(build.status),
                intake_error_code=build.intake_error_code,
                created_at=build.created_at,
            )

    @app.get(
        "/api/v1/projects/{project_id}/builds",
        response_model=BuildListResponse,
        tags=["uploads"],
    )
    async def list_builds(
        request: Request,
        project_id: uuid.UUID,
        org_id: Annotated[uuid.UUID, Query()],
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
        cursor: Annotated[uuid.UUID | None, Query()] = None,
        principal: AuthenticatedPrincipal = Depends(get_principal),  # noqa: B008
    ) -> BuildListResponse:
        factory = _session_factory(request)
        async with factory() as session, session.begin():
            user = await get_or_provision_user(session, principal)
        await require_org_role(request, org_id, user, Permission.VIEW_FINDINGS_AND_REPORTS)

        async with tenant_session(factory, org_id) as session:
            stmt = (
                select(Build)
                .where(Build.project_id == project_id)
                .order_by(Build.id)
                .limit(limit + 1)
            )
            if cursor is not None:
                stmt = stmt.where(Build.id > cursor)
            rows = (await session.execute(stmt)).scalars().all()
            has_more = len(rows) > limit
            items = [
                BuildOut(
                    id=b.id,
                    project_id=b.project_id,
                    platform=PlatformEnum(b.platform),
                    artifact_type=ArtifactTypeEnum(b.artifact_type),
                    sha256=b.sha256,
                    size_bytes=b.size_bytes,
                    status=BuildStatusEnum(b.status),
                    intake_error_code=b.intake_error_code,
                    created_at=b.created_at,
                )
                for b in rows[:limit]
            ]
            next_cursor = str(rows[limit - 1].id) if has_more and items else None
            return BuildListResponse(items=items, next_cursor=next_cursor)

    @app.get("/api/v1/builds/{build_id}", response_model=BuildOut, tags=["uploads"])
    async def get_build(
        request: Request,
        build_id: uuid.UUID,
        org_id: Annotated[uuid.UUID, Query()],
        principal: AuthenticatedPrincipal = Depends(get_principal),  # noqa: B008
    ) -> BuildOut:
        factory = _session_factory(request)
        async with factory() as session, session.begin():
            user = await get_or_provision_user(session, principal)
        await require_org_role(request, org_id, user, Permission.VIEW_FINDINGS_AND_REPORTS)

        async with tenant_session(factory, org_id) as session:
            b = (
                await session.execute(select(Build).where(Build.id == build_id))
            ).scalar_one_or_none()
            if b is None:
                raise ProblemDetailError(
                    status_code=404,
                    code="authz.not_found",
                    title="Resource not found",
                    detail="Build not found.",
                )
            return BuildOut(
                id=b.id,
                project_id=b.project_id,
                platform=PlatformEnum(b.platform),
                artifact_type=ArtifactTypeEnum(b.artifact_type),
                sha256=b.sha256,
                size_bytes=b.size_bytes,
                status=BuildStatusEnum(b.status),
                intake_error_code=b.intake_error_code,
                created_at=b.created_at,
            )

    return app
