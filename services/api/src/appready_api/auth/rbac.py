"""Role-Based Access Control matrix (FRD.md §1, FR-AUTH-005)."""

from __future__ import annotations

from enum import StrEnum

from appready_api.enums import RoleEnum
from appready_api.errors import ProblemDetailError


class Permission(StrEnum):
    PROJECT_CREATE = "project:create"
    PROJECT_UPDATE = "project:update"
    PROJECT_DELETE = "project:delete"
    BUILD_UPLOAD_OR_SCAN = "build:upload_or_scan"
    FINDING_CHANGE_STATUS = "finding:change_status"
    VIEW_FINDINGS_AND_REPORTS = "view:findings_and_reports"
    MANAGE_ORG_SETTINGS_AND_MEMBERS = "org:manage"
    DELETE_ARTIFACTS_OR_EXPORT = "data:delete_or_export"


ROLE_PERMISSIONS: dict[RoleEnum, frozenset[Permission]] = {
    RoleEnum.OWNER: frozenset(Permission),
    RoleEnum.ADMIN: frozenset(Permission),
    RoleEnum.MEMBER: frozenset(
        {
            Permission.PROJECT_CREATE,
            Permission.BUILD_UPLOAD_OR_SCAN,
            Permission.FINDING_CHANGE_STATUS,
            Permission.VIEW_FINDINGS_AND_REPORTS,
        }
    ),
    RoleEnum.VIEWER: frozenset({Permission.VIEW_FINDINGS_AND_REPORTS}),
}


def has_permission(role: RoleEnum, permission: Permission) -> bool:
    """Return True iff `role` grants `permission` per FRD.md §1."""
    return permission in ROLE_PERMISSIONS[role]


def require_permission(role: RoleEnum, permission: Permission) -> None:
    """Raise 403 ProblemDetailError if `role` does not grant `permission`."""
    if not has_permission(role, permission):
        raise ProblemDetailError(
            status_code=403,
            code="authz.forbidden",
            title="Insufficient permissions",
            detail=f"Role {role.value} does not permit {permission.value}.",
        )
