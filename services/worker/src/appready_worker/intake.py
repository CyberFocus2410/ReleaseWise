"""Sandboxed artifact intake validator & safe extractor (FR-UPL-001..008, T-01).

All uploads are treated as hostile. No best-effort parsing; any violation raises
`IntakeError` with a stable problem code so the quarantine object is never promoted.
"""

from __future__ import annotations

import errno
import hashlib
import io
import posixpath
import stat
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol

from appready_api.enums import ArtifactTypeEnum

SUPPORTED_EXTENSIONS: dict[str, ArtifactTypeEnum] = {
    ".apk": ArtifactTypeEnum.APK,
    ".aab": ArtifactTypeEnum.AAB,
    ".ipa": ArtifactTypeEnum.IPA,
}


@dataclass(frozen=True)
class IntakeLimits:
    """Provisional upload/extraction limits (FR-UPL-005)."""

    max_upload_bytes: int = 1024 * 1024 * 1024  # 1 GiB
    max_uncompressed_bytes: int = 4 * 1024 * 1024 * 1024  # 4 GiB
    max_entries: int = 50_000
    max_compression_ratio: float = 100.0
    max_nesting_depth: int = 3


class IntakeError(Exception):
    """Deterministic intake rejection with stable FRD §12 error code."""

    def __init__(self, code: str, detail: str, *, stage: str = "intake") -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.stage = stage


@dataclass(frozen=True)
class IntakeResult:
    """Verified artifact metadata produced by intake."""

    artifact_type: ArtifactTypeEnum
    sha256: str
    size_bytes: int
    uncompressed_bytes: int
    entry_count: int
    extracted_files: tuple[str, ...]


class AvScanner(Protocol):
    """Antivirus scanner interface (FR-UPL-007)."""

    def scan_file(self, path: Path) -> bool: ...


def detect_expected_type_from_filename(filename: str) -> ArtifactTypeEnum:
    """Validate file extension against FR-UPL-001 (.apk, .aab, .ipa only)."""
    suffix = Path(filename).suffix.lower()
    if suffix not in SUPPORTED_EXTENSIONS:
        raise IntakeError(
            "upload.unsupported_format",
            "AppReady supports APK, AAB and IPA files.",
            stage="extension_check",
        )
    return SUPPORTED_EXTENSIONS[suffix]


def _validate_member_path(name: str) -> PurePosixPath:
    if "\x00" in name:
        raise IntakeError(
            "upload.limit_exceeded", "Null byte in archive entry.", stage="path_check"
        )
    if name.startswith("/") or name.startswith("\\") or (len(name) >= 2 and name[1] == ":"):
        raise IntakeError(
            "upload.limit_exceeded",
            f"Absolute path forbidden in archive: {name}",
            stage="path_check",
        )
    normalized = posixpath.normpath(name.replace("\\", "/"))
    parts = PurePosixPath(normalized).parts
    if ".." in parts:
        raise IntakeError(
            "upload.limit_exceeded",
            f"Path traversal forbidden in archive: {name}",
            stage="path_check",
        )
    return PurePosixPath(normalized)


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def _inspect_zip_recursive(
    stream: io.BufferedReader | io.BytesIO,
    *,
    limits: IntakeLimits,
    depth: int,
    extract_dir: Path | None,
    total_uncompressed: list[int],
    total_entries: list[int],
    top_level_names: list[str],
    upload_size: int,
) -> None:
    if depth > limits.max_nesting_depth:
        raise IntakeError(
            "upload.limit_exceeded",
            f"Archive nesting depth exceeds limit ({limits.max_nesting_depth}).",
            stage="nesting_check",
        )

    try:
        zf = zipfile.ZipFile(stream, mode="r")
    except (zipfile.BadZipFile, OSError, EOFError, NotImplementedError) as exc:
        raise IntakeError(
            "upload.malformed",
            f"We couldn't read this file (zip_open: {exc}).",
            stage="zip_open",
        ) from exc

    with zf:
        for info in zf.infolist():
            total_entries[0] += 1
            if total_entries[0] > limits.max_entries:
                raise IntakeError(
                    "upload.limit_exceeded",
                    f"File exceeds entry count limit ({limits.max_entries}).",
                    stage="entry_count",
                )

            if _is_symlink(info):
                raise IntakeError(
                    "upload.limit_exceeded",
                    f"Symlink entries are forbidden: {info.filename}",
                    stage="symlink_check",
                )

            rel_path = _validate_member_path(info.filename)
            if info.is_dir():
                continue

            if depth == 1:
                top_level_names.append(rel_path.as_posix())

            # Stream entry with strict byte counting to defeat header-lying zip bombs
            entry_bytes = 0
            nested_buf: io.BytesIO | None = None
            is_nested_archive = rel_path.suffix.lower() in {".zip", ".apk", ".aab", ".ipa"}
            if is_nested_archive:
                nested_buf = io.BytesIO()

            target_file = None
            try:
                if extract_dir is not None and depth == 1:
                    dest = (extract_dir / rel_path).resolve()
                    if not dest.is_relative_to(extract_dir.resolve()):
                        raise IntakeError(
                            "upload.limit_exceeded",
                            "Extracted path escapes root directory.",
                            stage="path_escape",
                        )
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    target_file = dest.open("wb")
                with zf.open(info, mode="r") as member:
                    while True:
                        chunk = member.read(65536)
                        if not chunk:
                            break
                        entry_bytes += len(chunk)
                        total_uncompressed[0] += len(chunk)
                        if total_uncompressed[0] > limits.max_uncompressed_bytes:
                            raise IntakeError(
                                "upload.limit_exceeded",
                                "File exceeds expanded_size limit.",
                                stage="expanded_size",
                            )
                        if upload_size > 0:
                            ratio = total_uncompressed[0] / upload_size
                            if ratio > limits.max_compression_ratio:
                                raise IntakeError(
                                    "upload.limit_exceeded",
                                    "File exceeds compression_ratio limit.",
                                    stage="compression_ratio",
                                )
                        if target_file is not None:
                            target_file.write(chunk)
                        if nested_buf is not None:
                            nested_buf.write(chunk)
            except IntakeError:
                raise
            except (
                zipfile.BadZipFile,
                RuntimeError,
                OSError,
                EOFError,
                NotImplementedError,
                zlib.error,
            ) as exc:
                if isinstance(exc, OSError) and exc.errno in (
                    errno.ENOSPC,
                    errno.EDQUOT,
                    errno.ENOMEM,
                ):
                    raise
                raise IntakeError(
                    "upload.malformed",
                    f"We couldn't read this file (entry_read: {exc}).",
                    stage="entry_read",
                ) from exc
            finally:
                if target_file is not None:
                    target_file.close()

            if nested_buf is not None:
                nested_buf.seek(0)
                _inspect_zip_recursive(
                    nested_buf,
                    limits=limits,
                    depth=depth + 1,
                    extract_dir=None,
                    total_uncompressed=total_uncompressed,
                    total_entries=total_entries,
                    top_level_names=top_level_names,
                    upload_size=upload_size,
                )


def _detect_content_type(names: list[str]) -> ArtifactTypeEnum | None:
    name_set = set(names)
    has_android_manifest = "AndroidManifest.xml" in name_set
    has_dex_or_res = any(
        (n.startswith("classes") and n.endswith(".dex")) or n == "resources.arsc" for n in name_set
    )
    if has_android_manifest and has_dex_or_res:
        return ArtifactTypeEnum.APK

    has_bundle_config = "BundleConfig.pb" in name_set
    has_base_module = any(n.startswith("base/") for n in name_set)
    if has_bundle_config and has_base_module:
        return ArtifactTypeEnum.AAB

    has_ipa_plist = any(
        n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2
        for n in name_set
    )
    if has_ipa_plist:
        return ArtifactTypeEnum.IPA

    return None


def validate_and_extract_artifact(
    artifact_path: Path,
    *,
    declared_filename: str,
    extract_dir: Path,
    limits: IntakeLimits | None = None,
) -> IntakeResult:
    """Validate an uploaded artifact in quarantine and extract it safely."""
    cfg = limits or IntakeLimits()
    expected_type = detect_expected_type_from_filename(declared_filename)

    size_bytes = artifact_path.stat().st_size
    if size_bytes > cfg.max_upload_bytes:
        raise IntakeError(
            "upload.limit_exceeded",
            f"File exceeds upload_size limit ({cfg.max_upload_bytes} bytes).",
            stage="upload_size",
        )
    if size_bytes < 4:
        raise IntakeError(
            "upload.malformed",
            "We couldn't read this file (truncated_header).",
            stage="magic_bytes",
        )

    sha256_hasher = hashlib.sha256()
    with artifact_path.open("rb") as f:
        magic = f.read(4)
        if magic not in (b"PK\x03\x04", b"PK\x05\x06"):
            raise IntakeError(
                "upload.malformed",
                "We couldn't read this file (invalid_zip_signature).",
                stage="magic_bytes",
            )
        f.seek(0)
        while chunk := f.read(65536):
            sha256_hasher.update(chunk)

    total_uncompressed = [0]
    total_entries = [0]
    top_level_names: list[str] = []

    with artifact_path.open("rb") as f:
        _inspect_zip_recursive(
            f,
            limits=cfg,
            depth=1,
            extract_dir=extract_dir,
            total_uncompressed=total_uncompressed,
            total_entries=total_entries,
            top_level_names=top_level_names,
            upload_size=size_bytes,
        )

    detected_type = _detect_content_type(top_level_names)
    if detected_type is None or detected_type != expected_type:
        raise IntakeError(
            "upload.type_mismatch",
            f"This file isn't a valid {expected_type.value}.",
            stage="content_typing",
        )

    return IntakeResult(
        artifact_type=detected_type,
        sha256=sha256_hasher.hexdigest(),
        size_bytes=size_bytes,
        uncompressed_bytes=total_uncompressed[0],
        entry_count=total_entries[0],
        extracted_files=tuple(sorted(top_level_names)),
    )
