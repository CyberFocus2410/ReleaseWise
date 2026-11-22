"""Canonical enumerations from docs/PRD.md §3, docs/memory.md §7, and docs/architecture.md §8.

No synonyms are permitted anywhere in the codebase.
"""

from __future__ import annotations

from enum import StrEnum


class CheckResultEnum(StrEnum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    NOT_ASSESSED = "NOT_ASSESSED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


class ScanStatusEnum(StrEnum):
    QUEUED = "QUEUED"
    VALIDATING = "VALIDATING"
    RUNNING = "RUNNING"
    COMPLETE = "COMPLETE"
    COMPLETE_WITH_GAPS = "COMPLETE_WITH_GAPS"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class SeverityEnum(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ConfidenceEnum(StrEnum):
    DETERMINISTIC = "DETERMINISTIC"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class EvidenceTypeEnum(StrEnum):
    STATIC = "STATIC"
    DYNAMIC = "DYNAMIC"
    DECLARATION = "DECLARATION"
    METADATA = "METADATA"
    MANUAL = "MANUAL"
    EXTERNAL_TOOL = "EXTERNAL_TOOL"


class FindingStatusEnum(StrEnum):
    OPEN = "OPEN"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    FIXED = "FIXED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class RuleTypeEnum(StrEnum):
    MANDATORY_TECHNICAL = "MANDATORY_TECHNICAL"
    POLICY_GUIDANCE = "POLICY_GUIDANCE"
    RECOMMENDATION = "RECOMMENDATION"
    MANUAL_CHECKLIST = "MANUAL_CHECKLIST"


class RoleEnum(StrEnum):
    OWNER = "OWNER"
    ADMIN = "ADMIN"
    MEMBER = "MEMBER"
    VIEWER = "VIEWER"


class PlatformEnum(StrEnum):
    ANDROID = "ANDROID"
    IOS = "IOS"


class RulePlatformEnum(StrEnum):
    ANDROID = "ANDROID"
    IOS = "IOS"
    CROSS = "CROSS"


class ArtifactTypeEnum(StrEnum):
    APK = "APK"
    AAB = "AAB"
    IPA = "IPA"


class BuildStatusEnum(StrEnum):
    UPLOADING = "UPLOADING"
    VALIDATING = "VALIDATING"
    READY = "READY"
    REJECTED = "REJECTED"


class FindingSourceEnum(StrEnum):
    """Canonical finding sources (architecture.md §5.2). AI is explicitly excluded."""

    RULE = "RULE"
    DECLARATION = "DECLARATION"
    MANUAL = "MANUAL"


class NotAssessedReasonEnum(StrEnum):
    INPUT_MISSING = "INPUT_MISSING"
    REQUIRES_SOURCE = "REQUIRES_SOURCE"
    REQUIRES_DYNAMIC = "REQUIRES_DYNAMIC"
    REQUIRES_MACOS_TOOLCHAIN = "REQUIRES_MACOS_TOOLCHAIN"
    UNSUPPORTED_FORMAT_VARIANT = "UNSUPPORTED_FORMAT_VARIANT"
    HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"
    INSUFFICIENT_IDENTIFIERS = "INSUFFICIENT_IDENTIFIERS"
    OUT_OF_SCOPE_FORM_FACTOR = "OUT_OF_SCOPE_FORM_FACTOR"
    RULE_NOT_YET_EFFECTIVE = "RULE_NOT_YET_EFFECTIVE"


class ErrorCodeEnum(StrEnum):
    ENGINE_TIMEOUT = "ENGINE_TIMEOUT"
    ENGINE_CRASH = "ENGINE_CRASH"
    PARSE_FAILURE = "PARSE_FAILURE"
    RESOURCE_LIMIT = "RESOURCE_LIMIT"
    WORKER_LOST = "WORKER_LOST"
    STORAGE_FAILURE = "STORAGE_FAILURE"
    RULE_EVAL_EXCEPTION = "RULE_EVAL_EXCEPTION"


class JobStatusEnum(StrEnum):
    QUEUED = "QUEUED"
    LEASED = "LEASED"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED_RETRYABLE = "FAILED_RETRYABLE"
    FAILED_FINAL = "FAILED_FINAL"
