"""Unit & fixture tests for M3 hostile archive intake (FR-UPL-001..006, T-01)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fixtures.builders.build_m3_fixtures import build_hostile_fixtures

from appready_api.enums import ArtifactTypeEnum
from appready_worker.intake import (
    IntakeError,
    IntakeLimits,
    validate_and_extract_artifact,
)


@pytest.fixture(scope="module")
def m3_fixtures_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("m3_fixtures")
    build_hostile_fixtures(d)
    return d


def test_valid_apk_aab_ipa_accepted(m3_fixtures_dir: Path, tmp_path: Path) -> None:
    apk = validate_and_extract_artifact(
        m3_fixtures_dir / "valid_minimal.apk",
        declared_filename="app.apk",
        extract_dir=tmp_path / "apk",
    )
    assert apk.artifact_type is ArtifactTypeEnum.APK
    assert len(apk.sha256) == 64

    aab = validate_and_extract_artifact(
        m3_fixtures_dir / "valid_minimal.aab",
        declared_filename="app.aab",
        extract_dir=tmp_path / "aab",
    )
    assert aab.artifact_type is ArtifactTypeEnum.AAB

    ipa = validate_and_extract_artifact(
        m3_fixtures_dir / "valid_minimal.ipa",
        declared_filename="app.ipa",
        extract_dir=tmp_path / "ipa",
    )
    assert ipa.artifact_type is ArtifactTypeEnum.IPA


def test_unsupported_extension_rejected(m3_fixtures_dir: Path, tmp_path: Path) -> None:
    with pytest.raises(IntakeError) as exc_info:
        validate_and_extract_artifact(
            m3_fixtures_dir / "valid_minimal.apk",
            declared_filename="app.exe",
            extract_dir=tmp_path / "exe",
        )
    assert exc_info.value.code == "upload.unsupported_format"


def test_type_mismatch_rejected(m3_fixtures_dir: Path, tmp_path: Path) -> None:
    with pytest.raises(IntakeError) as exc_info:
        validate_and_extract_artifact(
            m3_fixtures_dir / "mismatch.apk",
            declared_filename="mismatch.apk",
            extract_dir=tmp_path / "mismatch",
        )
    assert exc_info.value.code == "upload.type_mismatch"


def test_truncated_archive_rejected(m3_fixtures_dir: Path, tmp_path: Path) -> None:
    with pytest.raises(IntakeError) as exc_info:
        validate_and_extract_artifact(
            m3_fixtures_dir / "truncated.apk",
            declared_filename="truncated.apk",
            extract_dir=tmp_path / "trunc",
        )
    assert exc_info.value.code == "upload.malformed"


def test_path_traversal_rejected(m3_fixtures_dir: Path, tmp_path: Path) -> None:
    with pytest.raises(IntakeError) as exc_info:
        validate_and_extract_artifact(
            m3_fixtures_dir / "traversal.apk",
            declared_filename="traversal.apk",
            extract_dir=tmp_path / "trav",
        )
    assert exc_info.value.code == "upload.limit_exceeded"


def test_symlink_rejected(m3_fixtures_dir: Path, tmp_path: Path) -> None:
    with pytest.raises(IntakeError) as exc_info:
        validate_and_extract_artifact(
            m3_fixtures_dir / "symlink.apk",
            declared_filename="symlink.apk",
            extract_dir=tmp_path / "sym",
        )
    assert exc_info.value.code == "upload.limit_exceeded"


def test_zip_bomb_ratio_rejected(m3_fixtures_dir: Path, tmp_path: Path) -> None:
    with pytest.raises(IntakeError) as exc_info:
        validate_and_extract_artifact(
            m3_fixtures_dir / "zip_bomb.apk",
            declared_filename="zip_bomb.apk",
            extract_dir=tmp_path / "bomb",
        )
    assert exc_info.value.code == "upload.limit_exceeded"


def test_nested_depth_exceeded_rejected(m3_fixtures_dir: Path, tmp_path: Path) -> None:
    with pytest.raises(IntakeError) as exc_info:
        validate_and_extract_artifact(
            m3_fixtures_dir / "nested_deep.apk",
            declared_filename="nested_deep.apk",
            extract_dir=tmp_path / "nested",
        )
    assert exc_info.value.code == "upload.limit_exceeded"


def test_oversize_upload_rejected(m3_fixtures_dir: Path, tmp_path: Path) -> None:
    tiny_limits = IntakeLimits(max_upload_bytes=10)
    with pytest.raises(IntakeError) as exc_info:
        validate_and_extract_artifact(
            m3_fixtures_dir / "valid_minimal.apk",
            declared_filename="valid_minimal.apk",
            extract_dir=tmp_path / "oversize",
            limits=tiny_limits,
        )
    assert exc_info.value.code == "upload.limit_exceeded"
