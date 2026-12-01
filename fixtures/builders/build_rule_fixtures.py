"""Deterministic fixture builder for every active Android and iOS rule (Round 4 Item 1)."""

from __future__ import annotations

import hashlib
import io
import json
import plistlib
import struct
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "fixtures" / "rules"


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 28, 0, 0, 0))
            zf.writestr(info, entries[name])
    return buf.getvalue()


def _make_macho_64(*, pie: bool = True, encrypted: bool = False, symbols: bytes = b"") -> bytes:
    flags = 0x200000 if pie else 0x0
    # 64-bit Mach-O header (little-endian, 32 bytes)
    ncmds = 1 if encrypted else 0
    sizeofcmds = 24 if encrypted else 0
    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,  # MH_MAGIC_64
        0x0100000C,  # CPU_TYPE_ARM64
        0,
        2,  # MH_EXECUTE
        ncmds,
        sizeofcmds,
        flags,
        0,
    )
    lc = b""
    if encrypted:
        # LC_ENCRYPTION_INFO_64 (0x2C), cmdsize=24, cryptoff=0, cryptsize=0, cryptid=1
        lc = struct.pack("<IIIIII", 0x2C, 24, 0, 0, 1, 0)
    return header + lc + symbols


def _make_apk(
    *,
    pkg: str = "com.appready.sample",
    target_sdk: int = 36,
    extra_manifest_attrs: str = "",
    extra_manifest_body: str = "",
    extra_files: dict[str, bytes] | None = None,
) -> bytes:
    manifest = (
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}">'
        f'<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="{target_sdk}"/>'
        f"<application {extra_manifest_attrs}>{extra_manifest_body}</application>"
        "</manifest>"
    ).encode()
    entries: dict[str, bytes] = {
        "AndroidManifest.xml": manifest,
        "classes.dex": b"dex\n035\x00" + b"\x00" * 24,
        "META-INF/CERT.RSA": b"CN=Release,O=AppReady,C=US",
    }
    if extra_files:
        entries.update(extra_files)
    return _zip_bytes(entries)


def _make_aab(
    *,
    valid: bool = True,
    include_debug_cert: bool = False,
    include_manifest: bool = True,
    corrupt_bundle_config: bool = False,
) -> bytes:
    entries: dict[str, bytes] = {
        "base/dex/classes.dex": b"dex\n035\x00" + b"\x00" * 24,
        "base/resources.pb": b"\x08\x01",
    }
    if include_manifest:
        entries["base/manifest/AndroidManifest.xml"] = (
            b'<manifest package="com.appready.sample">'
            b'<uses-sdk android:targetSdkVersion="36"/><application android:allowBackup="false"/>'
            b"</manifest>"
        )
    if valid:
        entries["BundleConfig.pb"] = b"" if corrupt_bundle_config else b"\x08\x01\x12\x051.0.0"
    if include_debug_cert:
        entries["META-INF/CERT.RSA"] = b"CN=Android Debug,O=Android,C=US"
    return _zip_bytes(entries)


def _make_ipa(
    *,
    sdk_name: str = "iphoneos26.0",
    bundle_id: str = "com.appready.iosapp",
    short_ver: str = "1.0.0",
    build_ver: str = "10",
    pie: bool = True,
    encrypted: bool = False,
    macho_symbols: bytes = b"",
    include_privacy_manifest: bool = True,
    privacy_manifest_bytes: bytes | None = None,
    info_extra: dict[str, object] | None = None,
    include_export_compliance: bool = True,
    prov_plist: dict[str, object] | None = None,
    extra_files: dict[str, bytes] | None = None,
) -> bytes:
    info: dict[str, object] = {
        "CFBundleExecutable": "App",
        "CFBundleIdentifier": bundle_id,
        "CFBundleShortVersionString": short_ver,
        "CFBundleVersion": build_ver,
        "DTSDKName": sdk_name,
    }
    if include_export_compliance:
        info["ITSAppUsesNonExemptEncryption"] = False
    if info_extra:
        info.update(info_extra)

    prov_data = prov_plist if prov_plist is not None else {"Entitlements": {"get-task-allow": False}}
    prov_bytes = b"CMS_HEADER" + plistlib.dumps(prov_data, fmt=plistlib.FMT_XML) + b"CMS_FOOTER"

    entries: dict[str, bytes] = {
        "Payload/App.app/Info.plist": plistlib.dumps(info, fmt=plistlib.FMT_XML),
        "Payload/App.app/embedded.mobileprovision": prov_bytes,
        "Payload/App.app/App": _make_macho_64(
            pie=pie, encrypted=encrypted, symbols=macho_symbols
        ),
    }
    if include_privacy_manifest:
        pm_bytes = (
            privacy_manifest_bytes
            if privacy_manifest_bytes is not None
            else plistlib.dumps(
                {
                    "NSPrivacyTracking": False,
                    "NSPrivacyTrackingDomains": [],
                    "NSPrivacyCollectedDataTypes": [],
                    "NSPrivacyAccessedAPITypes": [
                        {
                            "NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryFileTimestamp",
                            "NSPrivacyAccessedAPITypeReasons": ["C617.1"],
                        }
                    ],
                },
                fmt=plistlib.FMT_XML,
            )
        )
        entries["Payload/App.app/PrivacyInfo.xcprivacy"] = pm_bytes
    if extra_files:
        for k, v in extra_files.items():
            entries[f"Payload/App.app/{k}"] = v
    return _zip_bytes(entries)


def build_all() -> dict[str, dict[str, str]]:
    specs: dict[str, dict[str, tuple[str, bytes, str]]] = {
        # Android active rules
        "RULE-AND-001": {
            "pos": ("apk", _make_apk(target_sdk=35), "targetSdkVersion=35 < 36 (FAILED)"),
            "neg": ("apk", _make_apk(target_sdk=36), "targetSdkVersion=36 >= 36 (PASSED)"),
            "edge": ("apk", _make_apk(target_sdk=34), "targetSdkVersion=34 boundary (FAILED)"),
        },
        "RULE-AND-003": {
            "pos": (
                "apk",
                _make_apk(extra_manifest_attrs='android:usesCleartextTraffic="true"'),
                "usesCleartextTraffic=true (FAILED)",
            ),
            "neg": ("apk", _make_apk(), "no cleartext flag (PASSED)"),
            "edge": (
                "apk",
                _make_apk(
                    extra_files={
                        "res/xml/network_security_config.xml": (
                            b'<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>'
                        )
                    }
                ),
                "NSC cleartextTrafficPermitted=true (FAILED)",
            ),
        },
        "RULE-AND-004": {
            "pos": (
                "apk",
                _make_apk(extra_manifest_attrs='android:debuggable="true"'),
                "debuggable=true (FAILED)",
            ),
            "neg": ("apk", _make_apk(), "debuggable absent (PASSED)"),
            "edge": (
                "apk",
                _make_apk(extra_manifest_attrs='android:debuggable="false"'),
                "debuggable=false explicit (PASSED)",
            ),
        },
        "RULE-AND-005": {
            "pos": (
                "apk",
                _make_apk(extra_files={"META-INF/CERT.RSA": b"CN=Android Debug,O=Android,C=US"}),
                "Android Debug signer (FAILED)",
            ),
            "neg": ("apk", _make_apk(), "Release signer (PASSED)"),
            "edge": ("aab", _make_aab(valid=True, include_debug_cert=True), "AAB Play App Signing -> NOT_APPLICABLE"),
        },
        "RULE-AND-006": {
            "pos": ("apk", _make_apk(), "allowBackup default without rules (FAILED)"),
            "neg": (
                "apk",
                _make_apk(extra_manifest_attrs='android:allowBackup="false"'),
                "allowBackup=false (PASSED)",
            ),
            "edge": (
                "apk",
                _make_apk(extra_manifest_attrs='android:dataExtractionRules="@xml/rules"'),
                "dataExtractionRules present (PASSED)",
            ),
        },
        "RULE-AND-007": {
            "pos": (
                "apk",
                _make_apk(extra_manifest_body='<provider android:name=".P" android:exported="true"/>'),
                "exported provider without permission (FAILED)",
            ),
            "neg": ("apk", _make_apk(), "no unprotected exported components (PASSED)"),
            "edge": (
                "apk",
                _make_apk(
                    extra_manifest_body='<provider android:name=".P" android:exported="true" android:permission="com.appready.PERM"/>'
                ),
                "exported provider with permission (PASSED)",
            ),
        },
        "RULE-AND-009": {
            "pos": (
                "apk",
                _make_apk(extra_files={"assets/prod.env": b"AWS_SECRET=AKIAIOSFODNN7EXAMPLEKEY123"}),
                "AKIA key in assets/prod.env (FAILED)",
            ),
            "neg": ("apk", _make_apk(), "no embedded secrets (PASSED)"),
            "edge": (
                "apk",
                _make_apk(extra_files={"assets/readme.txt": b"no secret material here"}),
                "non-secret text asset (PASSED)",
            ),
        },
        "RULE-AND-010": {
            "pos": (
                "apk",
                _make_apk(extra_files={"META-INF/com.example_vuln.version": b"1.0.0"}),
                "versioned lib with OSV opt-in/vuln (FAILED with OSV or NOT_ASSESSED)",
            ),
            "neg": (
                "apk",
                _make_apk(extra_files={"META-INF/com.example_safe.version": b"2.0.0"}),
                "safe versioned lib (NOT_ASSESSED when opt-in off)",
            ),
            "edge": ("apk", _make_apk(), "no version identifiers -> INSUFFICIENT_IDENTIFIERS"),
        },
        "RULE-AND-011": {
            "pos": ("apk", _make_apk(pkg="com.example.demo"), "com.example.* package ID (FAILED)"),
            "neg": ("apk", _make_apk(pkg="com.appready.music"), "valid package ID (PASSED)"),
            "edge": ("apk", _make_apk(pkg="com.test.sample"), "com.test.* placeholder ID (FAILED)"),
        },
        "RULE-AND-012": {
            "pos": (
                "apk",
                _make_apk(
                    extra_files={
                        "res/xml/network_security_config.xml": (
                            b'<network-security-config><base-config><trust-anchors><certificates src="user"/></trust-anchors></base-config></network-security-config>'
                        )
                    }
                ),
                "trusts user CA in release (FAILED)",
            ),
            "neg": ("apk", _make_apk(), "no user CA trust (PASSED)"),
            "edge": (
                "apk",
                _make_apk(
                    extra_files={
                        "res/xml/network_security_config.xml": (
                            b'<network-security-config><base-config><trust-anchors><certificates src="system"/></trust-anchors></base-config></network-security-config>'
                        )
                    }
                ),
                "system CA only (PASSED)",
            ),
        },
        "RULE-AND-013": {
            "pos": (
                "apk",
                _make_apk(
                    extra_manifest_body='<intent-filter><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="https"/></intent-filter>'
                ),
                "https BROWSABLE without autoVerify (FAILED)",
            ),
            "neg": ("apk", _make_apk(), "no unverified app links (PASSED)"),
            "edge": (
                "apk",
                _make_apk(
                    extra_manifest_body='<intent-filter android:autoVerify="true"><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="https"/></intent-filter>'
                ),
                "autoVerify=true present (PASSED)",
            ),
        },
        "RULE-AND-015": {
            "pos": (
                "aab",
                _make_aab(valid=True, corrupt_bundle_config=True),
                "structurally complete AAB with empty/invalid BundleConfig.pb (FAILED)",
            ),
            "neg": ("aab", _make_aab(valid=True), "valid AAB with BundleConfig.pb + base manifest + dex + resources (PASSED)"),
            "edge": ("apk", _make_apk(), "APK artifact -> NOT_APPLICABLE"),
        },
        # iOS active rules (real minimal IPAs)
        "RULE-IOS-001": {
            "pos": ("ipa", _make_ipa(sdk_name="iphoneos18.5"), "DTSDKName iphoneos18.5 < 26 (FAILED)"),
            "neg": ("ipa", _make_ipa(sdk_name="iphoneos26.0"), "DTSDKName iphoneos26.0 >= 26 (PASSED)"),
            "edge": ("ipa", _make_ipa(sdk_name="iphoneos25.9"), "DTSDKName 25.9 boundary (FAILED)"),
        },
        "RULE-IOS-002": {
            "pos": (
                "ipa",
                _make_ipa(
                    privacy_manifest_bytes=plistlib.dumps(
                        {"NSPrivacyTracking": "invalid-non-bool"}, fmt=plistlib.FMT_XML
                    )
                ),
                "PrivacyInfo.xcprivacy with invalid schema type (FAILED)",
            ),
            "neg": ("ipa", _make_ipa(include_privacy_manifest=True), "valid PrivacyInfo.xcprivacy (PASSED)"),
            "edge": (
                "ipa",
                _make_ipa(privacy_manifest_bytes=b"not-a-valid-plist"),
                "malformed PrivacyInfo.xcprivacy (FAILED)",
            ),
        },
        "RULE-IOS-003": {
            "pos": (
                "ipa",
                _make_ipa(
                    macho_symbols=b"_stat\x00",
                    privacy_manifest_bytes=plistlib.dumps(
                        {"NSPrivacyTracking": False, "NSPrivacyAccessedAPITypes": []},
                        fmt=plistlib.FMT_XML,
                    ),
                ),
                "stat symbol without FileTimestamp declaration (FAILED)",
            ),
            "neg": (
                "ipa",
                _make_ipa(macho_symbols=b"_stat\x00"),
                "stat symbol with FileTimestamp declared (PASSED)",
            ),
            "edge": ("ipa", _make_ipa(encrypted=True), "encrypted binary -> NOT_ASSESSED"),
        },
        "RULE-IOS-005": {
            "pos": (
                "ipa",
                _make_ipa(macho_symbols=b"CLLocationManager\x00"),
                "CLLocationManager without NSLocationWhenInUseUsageDescription (FAILED)",
            ),
            "neg": (
                "ipa",
                _make_ipa(
                    macho_symbols=b"CLLocationManager\x00",
                    info_extra={"NSLocationWhenInUseUsageDescription": "Shows nearby transit stops."},
                ),
                "CLLocationManager with valid purpose string (PASSED)",
            ),
            "edge": (
                "ipa",
                _make_ipa(
                    macho_symbols=b"AVCaptureDevice\x00",
                    info_extra={"NSCameraUsageDescription": "Scan barcodes for inventory."},
                ),
                "AVCaptureDevice with NSCameraUsageDescription (PASSED)",
            ),
        },
        "RULE-IOS-006": {
            "pos": (
                "ipa",
                _make_ipa(info_extra={"NSCameraUsageDescription": "TODO"}),
                "placeholder TODO purpose string (FAILED)",
            ),
            "neg": (
                "ipa",
                _make_ipa(info_extra={"NSCameraUsageDescription": "Capture photos for expense receipts."}),
                "descriptive purpose string (PASSED)",
            ),
            "edge": (
                "ipa",
                _make_ipa(info_extra={"NSCameraUsageDescription": "Short"}),
                "purpose string < 10 chars (FAILED)",
            ),
        },
        "RULE-IOS-007": {
            "pos": (
                "ipa",
                _make_ipa(info_extra={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}),
                "NSAllowsArbitraryLoads=true (FAILED)",
            ),
            "neg": ("ipa", _make_ipa(), "default strict ATS (PASSED)"),
            "edge": (
                "ipa",
                _make_ipa(info_extra={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False}}),
                "explicit NSAllowsArbitraryLoads=false (PASSED)",
            ),
        },
        "RULE-IOS-008": {
            "pos": (
                "ipa",
                _make_ipa(prov_plist={"Entitlements": {"get-task-allow": True}}),
                "get-task-allow=true dev profile (FAILED)",
            ),
            "neg": ("ipa", _make_ipa(), "App Store distribution profile (PASSED)"),
            "edge": (
                "ipa",
                _make_ipa(prov_plist={"ProvisionedDevices": ["00008030-001"], "Entitlements": {"get-task-allow": False}}),
                "ad-hoc ProvisionedDevices (FAILED for App Store)",
            ),
        },
        "RULE-IOS-010": {
            "pos": ("ipa", _make_ipa(pie=False), "Mach-O without MH_PIE (FAILED)"),
            "neg": ("ipa", _make_ipa(pie=True), "Mach-O with MH_PIE (PASSED)"),
            "edge": ("ipa", _make_ipa(encrypted=True, pie=False), "encrypted binary -> NOT_ASSESSED"),
        },
        "RULE-IOS-011": {
            "pos": (
                "ipa",
                _make_ipa(extra_files={"config.env": b"AWS_SECRET=AKIAIOSFODNN7EXAMPLEKEY123"}),
                "embedded secret in config.env (FAILED)",
            ),
            "neg": ("ipa", _make_ipa(), "no embedded secrets (PASSED)"),
            "edge": (
                "ipa",
                _make_ipa(extra_files={"notes.txt": b"clean release notes"}),
                "clean text file in bundle (PASSED)",
            ),
        },
        "RULE-IOS-012": {
            "pos": (
                "ipa",
                _make_ipa(extra_files={"Frameworks/Vuln.framework/Info.plist": plistlib.dumps({"CFBundleShortVersionString": "1.0.0"})}),
                "versioned framework (NOT_ASSESSED without OSV opt-in)",
            ),
            "neg": ("ipa", _make_ipa(), "no third-party frameworks (NOT_ASSESSED when opt-in off)"),
            "edge": (
                "ipa",
                _make_ipa(extra_files={"Frameworks/Empty.framework/README.txt": b"no plist"}),
                "framework lacking version -> INSUFFICIENT_IDENTIFIERS",
            ),
        },
        "RULE-IOS-013": {
            "pos": (
                "ipa",
                _make_ipa(include_export_compliance=False),
                "missing ITSAppUsesNonExemptEncryption (FAILED)",
            ),
            "neg": ("ipa", _make_ipa(), "ITSAppUsesNonExemptEncryption present (PASSED)"),
            "edge": (
                "ipa",
                _make_ipa(info_extra={"ITSAppUsesNonExemptEncryption": True}),
                "ITSAppUsesNonExemptEncryption=true declared (PASSED)",
            ),
        },
        "RULE-IOS-014": {
            "pos": (
                "ipa",
                _make_ipa(bundle_id="com.example.test", short_ver="bad-ver"),
                "placeholder bundle ID + bad version (FAILED)",
            ),
            "neg": ("ipa", _make_ipa(), "valid bundle ID and semver (PASSED)"),
            "edge": (
                "ipa",
                _make_ipa(bundle_id="com.appready.valid", short_ver="2.1"),
                "two-part version format (PASSED)",
            ),
        },
        "RULE-IOS-015": {
            "pos": ("ipa", _make_ipa(short_ver="1.0.1"), "manual Xcode validation -> NOT_ASSESSED"),
            "neg": ("ipa", _make_ipa(short_ver="1.0.2"), "manual Xcode validation -> NOT_ASSESSED"),
            "edge": ("ipa", _make_ipa(short_ver="1.0.3"), "manual Xcode validation -> NOT_ASSESSED"),
        },
        "RULE-XPL-004": {
            "pos": ("apk", _make_apk(pkg="com.appready.xpl4pos"), "listing title='TODO App' -> FAILED"),
            "neg": ("apk", _make_apk(pkg="com.appready.xpl4neg"), "clean listing title -> PASSED"),
            "edge": ("ipa", _make_ipa(bundle_id="com.appready.xpl4edge"), "missing listing -> NOT_ASSESSED"),
        },
        "RULE-XPL-009": {
            "pos": ("apk", _make_apk(pkg="com.appready.xpl9pos"), "current_high_critical > previous -> FAILED"),
            "neg": ("apk", _make_apk(pkg="com.appready.xpl9neg"), "current_high_critical <= previous -> PASSED"),
            "edge": ("ipa", _make_ipa(bundle_id="com.appready.xpl9edge"), "no prior baseline -> NOT_APPLICABLE"),
        },
    }

    # For RULE-IOS-013 pos, remove ITSAppUsesNonExemptEncryption key cleanly
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lineage: dict[str, dict[str, str]] = {}
    for rule_id, cases in specs.items():
        rdir = OUT_DIR / rule_id
        rdir.mkdir(parents=True, exist_ok=True)
        for kind, (ext, blob, desc) in cases.items():
            if rule_id == "RULE-IOS-013" and kind == "pos":
                # Build IPA without ITSAppUsesNonExemptEncryption key
                info = {
                    "CFBundleExecutable": "App",
                    "CFBundleIdentifier": "com.appready.iosapp",
                    "CFBundleShortVersionString": "1.0.0",
                    "CFBundleVersion": "10",
                    "DTSDKName": "iphoneos26.0",
                }
                blob = _zip_bytes(
                    {
                        "Payload/App.app/Info.plist": plistlib.dumps(info, fmt=plistlib.FMT_XML),
                        "Payload/App.app/embedded.mobileprovision": b"CMS"
                        + plistlib.dumps({"Entitlements": {"get-task-allow": False}}, fmt=plistlib.FMT_XML),
                        "Payload/App.app/PrivacyInfo.xcprivacy": plistlib.dumps(
                            {"NSPrivacyTracking": False, "NSPrivacyAccessedAPITypes": []},
                            fmt=plistlib.FMT_XML,
                        ),
                        "Payload/App.app/App": _make_macho_64(),
                    }
                )
            fpath = rdir / f"{kind}.{ext}"
            fpath.write_bytes(blob)
            rel = fpath.relative_to(ROOT).as_posix()
            lineage[rel] = {
                "rule_id": rule_id,
                "case": kind,
                "sha256": hashlib.sha256(blob).hexdigest(),
                "bytes": str(len(blob)),
                "builder": "fixtures/builders/build_rule_fixtures.py",
                "description": desc,
            }

    (OUT_DIR / "SHA256SUMS.json").write_text(
        json.dumps(lineage, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"Built {len(lineage)} distinct rule fixtures -> {OUT_DIR}")
    return lineage


if __name__ == "__main__":
    build_all()
