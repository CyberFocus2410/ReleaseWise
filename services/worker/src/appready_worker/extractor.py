"""Real artifact evidence extractor for APK, AAB, and IPA bundles."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any

from appready_api.enums import ArtifactTypeEnum
from appready_worker.engines.android import (
    detect_apk_signing_schemes,
    parse_axml_manifest,
    parse_elf_pt_load_alignment,
    scan_bytes_for_secrets,
)
from appready_worker.engines.ios import (
    parse_macho_64,
    parse_plist_bytes,
    validate_privacy_manifest,
)


def _extract_embedded_plist(cms_bytes: bytes) -> dict[str, Any]:
    start = cms_bytes.find(b"<?xml")
    end = cms_bytes.find(b"</plist>")
    if start == -1 or end == -1:
        return {}
    return parse_plist_bytes(cms_bytes[start : end + len(b"</plist>")])


def extract_android_evidence(
    extract_dir: Path, artifact_type: ArtifactTypeEnum, *, raw_apk_path: Path | None = None
) -> dict[str, Any]:
    """Extract deterministic evidence from an extracted APK or AAB directory."""
    manifest_info: dict[str, Any] = {}
    manifest_path = (
        extract_dir / "base" / "manifest" / "AndroidManifest.xml"
        if artifact_type is ArtifactTypeEnum.AAB
        else extract_dir / "AndroidManifest.xml"
    )
    if manifest_path.exists():
        raw = manifest_path.read_bytes()
        text = raw.decode("utf-8", errors="ignore")
        if text.lstrip().startswith("<"):
            pkg_m = re.search(r'package="([^"]+)"', text)
            if pkg_m:
                manifest_info["package"] = pkg_m.group(1)
            tsdk_m = re.search(r'targetSdkVersion="(\d+)"', text)
            if tsdk_m:
                manifest_info["targetSdkVersion"] = int(tsdk_m.group(1))
            if 'android:debuggable="true"' in text:
                manifest_info["debuggable"] = True
            if 'android:usesCleartextTraffic="true"' in text:
                manifest_info["usesCleartextTraffic"] = True
            if 'android:allowBackup="false"' in text:
                manifest_info["allowBackup"] = False
            if "dataExtractionRules" in text or "fullBackupContent" in text:
                manifest_info["dataExtractionRules"] = True
            if 'android:exported="true"' in text:
                manifest_info["components"] = [
                    {
                        "name": "exported",
                        "exported": True,
                        "permission": "perm" if "android:permission=" in text else None,
                    }
                ]
            if "android.intent.category.BROWSABLE" in text:
                manifest_info["https_browsable_links"] = [
                    {"autoVerify": 'android:autoVerify="true"' in text}
                ]
        else:
            manifest_info = parse_axml_manifest(raw)

    elf_libs: list[dict[str, object]] = []
    for so_file in extract_dir.rglob("*.so"):
        try:
            elf_res = parse_elf_pt_load_alignment(so_file.read_bytes())
            if elf_res.is_64bit:
                elf_libs.append(
                    {
                        "path": so_file.relative_to(extract_dir).as_posix(),
                        "pt_load_align": elf_res.min_pt_load_align or 0,
                    }
                )
        except ValueError:
            continue

    secrets: list[dict[str, str]] = []
    for f in extract_dir.rglob("*"):
        if f.is_file() and f.suffix.lower() in {".env", ".properties", ".json", ".xml", ".txt"}:
            secrets.extend(
                scan_bytes_for_secrets(f.relative_to(extract_dir).as_posix(), f.read_bytes())
            )

    min_sdk_val = manifest_info.get("minSdkVersion")
    signing_info: dict[str, object] = {
        "subject": "Unknown",
        "schemes": detect_apk_signing_schemes(
            raw_apk_path,
            extract_dir,
            min_sdk=int(min_sdk_val) if isinstance(min_sdk_val, int) else None,
        ),
    }
    for cert in extract_dir.glob("META-INF/*"):
        if cert.suffix.upper() in {".RSA", ".DSA", ".EC"}:
            txt = cert.read_bytes().decode("latin-1", errors="ignore")
            if "Android Debug" in txt:
                signing_info["subject"] = "CN=Android Debug,O=Android,C=US"
            else:
                signing_info["subject"] = "CN=Release"
            break

    nsc_info = {"cleartextTrafficPermitted": False, "trustsUserCaInRelease": False}
    nsc_path = extract_dir / "res" / "xml" / "network_security_config.xml"
    if nsc_path.exists():
        nsc_text = nsc_path.read_text(encoding="utf-8", errors="ignore")
        if 'cleartextTrafficPermitted="true"' in nsc_text:
            nsc_info["cleartextTrafficPermitted"] = True
        if 'src="user"' in nsc_text:
            nsc_info["trustsUserCaInRelease"] = True

    packages: list[dict[str, str]] = []
    for ver_file in extract_dir.glob("META-INF/*.version"):
        packages.append(
            {
                "name": ver_file.stem,
                "version": ver_file.read_text(encoding="utf-8", errors="ignore").strip(),
            }
        )

    native_abis = sorted(
        {
            so.parent.name
            for so in extract_dir.glob("lib/*/*.so")
            if so.parent.name
        }
    )

    return {
        "android.manifest": manifest_info,
        "android.elf_libs": elf_libs,
        "android.native_abis": native_abis,
        "android.nsc": nsc_info,
        "android.signing": signing_info,
        "android.aab": {
            "valid": (extract_dir / "BundleConfig.pb").is_file()
            and (extract_dir / "BundleConfig.pb").stat().st_size > 0
            and (extract_dir / "base" / "manifest" / "AndroidManifest.xml").is_file()
            and (extract_dir / "base" / "resources.pb").is_file()
        },
        "packages": packages,
        "secrets": secrets,
    }


def extract_ios_evidence(extract_dir: Path) -> dict[str, Any]:
    """Extract deterministic evidence from an extracted IPA directory."""
    app_dirs = list((extract_dir / "Payload").glob("*.app"))
    if not app_dirs:
        return {}
    app_dir = app_dirs[0]

    info_plist: dict[str, Any] = {}
    info_path = app_dir / "Info.plist"
    if info_path.exists():
        try:
            info_plist = parse_plist_bytes(info_path.read_bytes())
        except ValueError:
            info_plist = {}

    pm_path = app_dir / "PrivacyInfo.xcprivacy"
    pm_info: dict[str, Any] = {
        "present": pm_path.exists(),
        "errors": [],
        "accessed_api_categories": [],
    }
    if pm_path.exists():
        try:
            pm_info["errors"] = validate_privacy_manifest(pm_path.read_bytes())
            parsed_pm = parse_plist_bytes(pm_path.read_bytes())
            pm_info["accessed_api_categories"] = [
                str(x.get("NSPrivacyAccessedAPIType", ""))
                for x in parsed_pm.get("NSPrivacyAccessedAPITypes", [])
                if isinstance(x, dict)
            ]
        except ValueError as exc:
            pm_info["errors"] = [str(exc)]

    prov_info: dict[str, Any] = {}
    prov_path = app_dir / "embedded.mobileprovision"
    if prov_path.exists():
        prov_plist = _extract_embedded_plist(prov_path.read_bytes())
        entitlements = prov_plist.get("Entitlements", {})
        if isinstance(entitlements, dict):
            prov_info["get_task_allow"] = entitlements.get("get-task-allow") is True
        prov_info["has_provisioned_devices"] = "ProvisionedDevices" in prov_plist
        prov_info["provisions_all_devices"] = prov_plist.get("ProvisionsAllDevices") is True

    macho_info: dict[str, Any] = {
        "is_encrypted": False,
        "has_pie": True,
        "required_reason_categories": [],
        "linked_protected_resources": [],
    }
    required_purpose_keys: list[str] = []
    exec_name = info_plist.get("CFBundleExecutable")
    if isinstance(exec_name, str) and (app_dir / exec_name).is_file():
        try:
            bin_bytes = (app_dir / exec_name).read_bytes()
            m = parse_macho_64(bin_bytes)
            macho_info["is_encrypted"] = m.is_encrypted
            macho_info["has_pie"] = m.has_pie
            if b"stat" in bin_bytes or b"getattrlist" in bin_bytes:
                macho_info["required_reason_categories"] = [
                    "NSPrivacyAccessedAPICategoryFileTimestamp"
                ]
            if b"CLLocationManager" in bin_bytes:
                required_purpose_keys.append("NSLocationWhenInUseUsageDescription")
            if b"AVCaptureDevice" in bin_bytes:
                required_purpose_keys.append("NSCameraUsageDescription")
        except ValueError:
            pass

    secrets: list[dict[str, str]] = []
    for f in app_dir.rglob("*"):
        if f.is_file() and f.suffix.lower() in {".env", ".plist", ".json", ".txt"}:
            secrets.extend(
                scan_bytes_for_secrets(f.relative_to(app_dir).as_posix(), f.read_bytes())
            )

    return {
        "ios.info_plist": info_plist,
        "ios.privacy_manifest": pm_info,
        "ios.provisioning": prov_info,
        "ios.macho": macho_info,
        "ios.required_purpose_keys": required_purpose_keys,
        "secrets": secrets,
    }


def extract_zip_to_dir(zip_path: Path, out_dir: Path) -> None:
    """Extract an already-validated archive to a clean scratch directory."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(out_dir)
