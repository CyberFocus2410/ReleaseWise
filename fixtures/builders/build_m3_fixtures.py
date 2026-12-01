"""Deterministic fixture builder for M3 valid & hostile archive fixtures (rules.md B.6)."""

from __future__ import annotations

import hashlib
import io
import json
import plistlib
import zipfile
from pathlib import Path


def _write_zip(path: Path, entries: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


def build_valid_apk(path: Path) -> None:
    # Minimal structural APK: AndroidManifest.xml + classes.dex
    _write_zip(
        path,
        {
            "AndroidManifest.xml": b"\x03\x00\x08\x00minimal-manifest",
            "classes.dex": b"dex\n035\x00",
        },
    )


def build_valid_aab(path: Path) -> None:
    # Minimal structural AAB: BundleConfig.pb + base/manifest/AndroidManifest.xml
    _write_zip(
        path,
        {
            "BundleConfig.pb": b"\x08\x01",
            "base/manifest/AndroidManifest.xml": b"\x03\x00\x08\x00",
        },
    )


def build_valid_ipa(path: Path) -> None:
    # Minimal structural IPA: Payload/FixtureApp.app/Info.plist (binary plist)
    plist_bytes = plistlib.dumps(
        {
            "CFBundleIdentifier": "com.example.fixture",
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleVersion": "1",
            "DTSDKName": "iphoneos26.0",
        },
        fmt=plistlib.FMT_BINARY,
    )
    _write_zip(
        path,
        {
            "Payload/FixtureApp.app/Info.plist": plist_bytes,
        },
    )


def build_hostile_fixtures(out_dir: Path) -> dict[str, str]:
    """Build all M3 valid + hostile fixtures and return {filename: sha256}."""
    out_dir.mkdir(parents=True, exist_ok=True)

    build_valid_apk(out_dir / "valid_minimal.apk")
    build_valid_aab(out_dir / "valid_minimal.aab")
    build_valid_ipa(out_dir / "valid_minimal.ipa")

    # 1. Type mismatch: valid zip without AndroidManifest.xml named .apk
    _write_zip(out_dir / "mismatch.apk", {"README.txt": b"not an apk"})

    # 2. Truncated/corrupt archive
    (out_dir / "truncated.apk").write_bytes(b"PK\x03\x04corrupt_truncated")

    # 3. Path traversal
    _write_zip(out_dir / "traversal.apk", {"../../evil.txt": b"pwn"})

    # 4. Symlink entry
    symlink_path = out_dir / "symlink.apk"
    with zipfile.ZipFile(symlink_path, "w") as zf:
        zi = zipfile.ZipInfo("link_to_etc")
        zi.create_system = 3  # Unix
        zi.external_attr = 0o120777 << 16  # S_IFLNK
        zf.writestr(zi, b"/etc/passwd")

    # 5. Zip bomb (highly compressible zeros exceeding 100:1 ratio)
    _write_zip(out_dir / "zip_bomb.apk", {"zeros.bin": b"\x00" * (2 * 1024 * 1024)})

    # 6. Nested archive depth > 3
    inner = io.BytesIO()
    for _ in range(4):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            if inner.tell() == 0:
                zf.writestr("leaf.txt", b"deep")
            else:
                zf.writestr("nested.zip", inner.getvalue())
        inner = buf
    (out_dir / "nested_deep.apk").write_bytes(inner.getvalue())

    manifest: dict[str, str] = {}
    for p in sorted(out_dir.iterdir()):
        if p.is_file() and p.name != "SHA256SUMS.json":
            manifest[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
    sums_path = out_dir / "SHA256SUMS.json"
    sums_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


if __name__ == "__main__":
    target = Path(__file__).resolve().parents[1] / "m3"
    build_hostile_fixtures(target)
