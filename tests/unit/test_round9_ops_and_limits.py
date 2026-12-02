"""Unit tests for Round 9 sandbox error mapping (422/RESOURCE_LIMIT) and receipt verification."""

from __future__ import annotations

import uuid
from dataclasses import replace

import httpx
import pytest

from appready_api.enums import ErrorCodeEnum
from appready_api.observability import create_deletion_receipt, verify_deletion_receipt
from appready_worker.intake import IntakeError
from appready_worker.sandbox import SandboxExecutionError, parse_in_sandbox


def test_deletion_receipt_hash_verifies_and_detects_tampering() -> None:
    receipt = create_deletion_receipt(
        org_id=uuid.uuid4(),
        object_hashes=["a" * 64, "b" * 64],
        db_rows_purged=2,
    )
    assert verify_deletion_receipt(receipt) is True
    tampered = replace(receipt, db_rows_purged=3)
    assert verify_deletion_receipt(tampered) is False


def test_sandbox_422_maps_to_typed_intake_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPREADY_SANDBOX_TOKEN", "tok")
    monkeypatch.setattr(
        httpx,
        "post",
        lambda *a, **kw: httpx.Response(
            422,
            json={
                "code": "upload.malformed",
                "detail": "bad zip",
                "parser": "zip",
                "stage": "open",
            },
        ),
    )
    with pytest.raises(IntakeError) as exc_info:
        parse_in_sandbox(
            b"PK\x03\x04", filename="a.apk", mode="extract", sandbox_url="http://sb:9100"
        )
    assert exc_info.value.code == "upload.malformed"
    assert exc_info.value.stage == "open"


@pytest.mark.parametrize(
    ("status_code", "expected_code"),
    [
        (507, ErrorCodeEnum.RESOURCE_LIMIT),
        (429, ErrorCodeEnum.RESOURCE_LIMIT),
        (413, ErrorCodeEnum.RESOURCE_LIMIT),
        (504, ErrorCodeEnum.ENGINE_TIMEOUT),
    ],
)
def test_sandbox_resource_and_timeout_status_mapping(
    status_code: int, expected_code: ErrorCodeEnum, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APPREADY_SANDBOX_TOKEN", "tok")
    monkeypatch.setattr(
        httpx,
        "post",
        lambda *a, **kw: httpx.Response(status_code, json={"code": expected_code.value}),
    )
    with pytest.raises(SandboxExecutionError) as exc_info:
        parse_in_sandbox(
            b"PK\x03\x04", filename="a.apk", mode="extract", sandbox_url="http://sb:9100"
        )
    assert exc_info.value.error_code == expected_code
