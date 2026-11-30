"""Regression tests for Round 6 fixes (Item 1 & Item 4)."""

from __future__ import annotations

import struct
import tempfile
from datetime import date
from pathlib import Path

from appready_api.enums import ArtifactTypeEnum, CheckResultEnum, PlatformEnum
from appready_rule_engine.evaluators.android import (
    eval_android_exported_components,
    eval_android_secrets,
)
from appready_rule_engine.models import RuleEvalContext
from appready_rulepack.catalog import build_default_rules
from appready_worker.engines.android import parse_axml_manifest, scan_bytes_for_secrets
from appready_worker.extractor import extract_android_evidence


def _build_axml(
    strings: list[str],
    elements: list[tuple[str, str, list[tuple[str, int, int]]]],
) -> bytes:
    """Build a minimal valid UTF-8 Android Binary XML (AXML) payload."""
    pool_entries = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(len(pool_entries))
        enc = s.encode("utf-8")
        pool_entries.extend(bytes([len(s) & 0x7F, len(enc) & 0x7F]))
        pool_entries.extend(enc)
        pool_entries.append(0)
    while len(pool_entries) % 4:
        pool_entries.append(0)

    hdr_size = 28
    str_start = hdr_size + len(offsets) * 4
    pool_size = str_start + len(pool_entries)
    pool = bytearray(
        struct.pack("<HHIIIIII", 0x0001, hdr_size, pool_size, len(strings), 0, 1 << 8, str_start, 0)
    )
    for off in offsets:
        pool.extend(struct.pack("<I", off))
    pool.extend(pool_entries)

    body = bytearray(pool)
    for kind, tag_name, attrs in elements:
        tag_idx = strings.index(tag_name)
        if kind == "start":
            attr_bytes = bytearray()
            for aname, dtype, dval in attrs:
                aname_idx = strings.index(aname)
                attr_bytes.extend(
                    struct.pack("<IIIHBBI", 0xFFFFFFFF, aname_idx, 0xFFFFFFFF, 8, 0, dtype, dval)
                )
            csize = 36 + len(attr_bytes)
            body.extend(
                struct.pack(
                    "<HHIIIIIHHHHHH",
                    0x0102,
                    16,
                    csize,
                    1,
                    0xFFFFFFFF,
                    0xFFFFFFFF,
                    tag_idx,
                    20,
                    20,
                    len(attrs),
                    0,
                    0,
                    0,
                )
            )
            body.extend(attr_bytes)
        else:
            body.extend(struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, tag_idx))

    total = 8 + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + bytes(body)


def test_regression_axml_version_code() -> None:
    strings = ["manifest", "package", "versionCode", "com.example.r7"]
    axml = _build_axml(
        strings,
        [
            ("start", "manifest", [("package", 0x03, 3), ("versionCode", 0x10, 42)]),
            ("end", "manifest", []),
        ],
    )
    parsed = parse_axml_manifest(axml)
    assert parsed.get("package") == "com.example.r7"
    assert parsed.get("versionCode") == 42


def test_regression_axml_permissions() -> None:
    strings = ["manifest", "uses-permission", "name", "android.permission.INTERNET"]
    axml = _build_axml(
        strings,
        [
            ("start", "manifest", []),
            ("start", "uses-permission", [("name", 0x03, 3)]),
            ("end", "uses-permission", []),
            ("end", "manifest", []),
        ],
    )
    parsed = parse_axml_manifest(axml)
    assert "android.permission.INTERNET" in parsed.get("permissions", [])


def test_regression_native_abis_extracted() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "lib" / "arm64-v8a").mkdir(parents=True)
        (root / "lib" / "x86_64").mkdir(parents=True)
        (root / "lib" / "arm64-v8a" / "libdemo.so").write_bytes(b"not-elf")
        (root / "lib" / "x86_64" / "libdemo.so").write_bytes(b"not-elf")
        ev = extract_android_evidence(root, ArtifactTypeEnum.APK)
        assert ev.get("android.native_abis") == ["arm64-v8a", "x86_64"]


def test_regression_and009_pem_body_check() -> None:
    # Magic header without PEM body (like Apache Tika MIME XML) must NOT trigger
    pem_hdr = "-----BEGIN " + "PRIVATE KEY-----"
    mime_xml = f'<match value="{pem_hdr}" type="string"/>'.encode()
    assert scan_bytes_for_secrets("assets/mime.xml", mime_xml) == []

    # Real PEM private key with base64 body MUST trigger
    rsa_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
    real_pem = f"{rsa_hdr}\nMIIEowIBAAKCAQEA1234567890abcdef".encode()
    hits = scan_bytes_for_secrets("assets/key.pem", real_pem)
    assert len(hits) == 1
    rule = next(r for r in build_default_rules() if r.id == "RULE-AND-009")
    ctx = RuleEvalContext(
        PlatformEnum.ANDROID, ArtifactTypeEnum.APK, {"secrets": hits}, {}, date(2026, 12, 2)
    )
    assert eval_android_secrets(rule, ctx).result is CheckResultEnum.FAILED


def test_regression_and007_launcher_exclusion() -> None:
    strings = [
        "manifest",
        "application",
        "activity",
        "intent-filter",
        "action",
        "category",
        "name",
        "exported",
        ".MainActivity",
        "android.intent.action.MAIN",
        "android.intent.category.LAUNCHER",
    ]
    axml = _build_axml(
        strings,
        [
            ("start", "manifest", []),
            ("start", "application", []),
            ("start", "activity", [("name", 0x03, 8), ("exported", 0x12, 1)]),
            ("start", "intent-filter", []),
            ("start", "action", [("name", 0x03, 9)]),
            ("end", "action", []),
            ("start", "category", [("name", 0x03, 10)]),
            ("end", "category", []),
            ("end", "intent-filter", []),
            ("end", "activity", []),
            ("end", "application", []),
            ("end", "manifest", []),
        ],
    )
    parsed = parse_axml_manifest(axml)
    assert len(parsed["components"]) == 1
    assert parsed["components"][0]["is_launcher"] is True
    rule = next(r for r in build_default_rules() if r.id == "RULE-AND-007")
    ctx = RuleEvalContext(
        PlatformEnum.ANDROID,
        ArtifactTypeEnum.APK,
        {"android.manifest": parsed},
        {},
        date(2026, 12, 2),
    )
    assert eval_android_exported_components(rule, ctx).result is CheckResultEnum.PASSED
