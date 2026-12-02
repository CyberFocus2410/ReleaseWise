"""Ground-truth diff comparing aapt2 + apksigner (+ optional readelf) vs AppReady extractor."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from appready_api.enums import ArtifactTypeEnum
from appready_worker.extractor import extract_android_evidence, extract_zip_to_dir

ROOT = Path(__file__).resolve().parents[1]


def _find_build_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    sdk_roots = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        str(Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk"),
    ]
    for root in sdk_roots:
        if not root:
            continue
        bt = Path(root) / "build-tools"
        if bt.is_dir():
            for ver_dir in sorted(bt.iterdir(), reverse=True):
                cand = ver_dir / name
                if cand.is_file():
                    return str(cand)
    return None


def _aapt2_and_apksigner_truth(apk: Path, aapt2: str, apksigner: str) -> dict[str, object]:
    badg = subprocess.run(
        [aapt2, "dump", "badging", str(apk)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    ).stdout
    xmlt = subprocess.run(
        [aapt2, "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    ).stdout
    pkg = re.search(r"package: name='([^']+)'", badg)
    vc = re.search(r"versionCode='([^']+)'", badg)
    min_s = re.search(r"(?:minSdkVersion|sdkVersion):'(\d+)'", badg)
    tgt_s = re.search(r"targetSdkVersion:'(\d+)'", badg)
    perms = sorted(set(re.findall(r"uses-permission: name='([^']+)'", badg)))
    nc = re.search(r"native-code: (.+)", badg)
    abis = sorted(re.findall(r"'([^']+)'", nc.group(1))) if nc else []

    app_m = re.search(r"E: application .*?(?=\n\s{0,4}E: |\Z)", xmlt, re.S)
    app_blk = app_m.group(0) if app_m else ""

    def bool_attr(name: str, blk: str) -> bool | None:
        pat = (
            rf"A:\s+(?:http://schemas\.android\.com/apk/res/android:|android:)?{name}"
            r"\([^)]+\)=(0x[0-9a-f]+|true|false|\(type [^)]+\)0x[0-9a-f]+)"
        )
        m = re.search(pat, blk)
        if not m:
            return None
        val = m.group(1)
        return (
            val in ("true", "0xffffffff", "0x1", "-1", "1")
            or val.endswith("0xffffffff")
            or val.endswith("0x1")
        )

    # Exported components (activity, activity-alias, service, receiver, provider)
    exported_names: list[str] = []
    comp_pattern = re.compile(
        r"^\s*E:\s+(activity|activity-alias|service|receiver|provider)\b(.*?)(?=^\s*E:\s+(?:activity|activity-alias|service|receiver|provider|uses-library|meta-data)\b|\Z)",
        re.M | re.S,
    )
    for m_comp in comp_pattern.finditer(xmlt):
        blk = m_comp.group(2)
        if bool_attr("exported", blk) is True:
            nm = re.search(
                r'A:\s+(?:http://schemas\.android\.com/apk/res/android:|android:)?name\([^)]+\)="([^"]+)"',
                blk,
            )
            if nm:
                exported_names.append(nm.group(1))

    # Signing schemes via apksigner verify --verbose
    sig_proc = subprocess.run(
        [apksigner, "verify", "--verbose", str(apk)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    sig_out = sig_proc.stdout + sig_proc.stderr
    schemes: list[str] = []
    for label, pat in (
        ("v1", r"Verified using v1 scheme.*:\s*true"),
        ("v2", r"Verified using v2 scheme.*:\s*true"),
        ("v3", r"Verified using v3 scheme.*:\s*true"),
        ("v3.1", r"Verified using v3\.1 scheme.*:\s*true"),
    ):
        if re.search(pat, sig_out):
            schemes.append(label)

    return {
        "package": pkg.group(1) if pkg else None,
        "versionCode": int(vc.group(1))
        if vc and vc.group(1).isdigit()
        else (vc.group(1) if vc else None),
        "minSdk": int(min_s.group(1)) if min_s else None,
        "targetSdk": int(tgt_s.group(1)) if tgt_s else None,
        "debuggable": bool_attr("debuggable", app_blk),
        "usesCleartextTraffic": bool_attr("usesCleartextTraffic", app_blk),
        "allowBackup": bool_attr("allowBackup", app_blk),
        "permissions": perms,
        "abis": abis,
        "exported_components": sorted(exported_names),
        "signing_schemes": sorted(schemes),
    }


def main() -> int:
    aapt2 = _find_build_tool("aapt2.exe" if os.name == "nt" else "aapt2")
    apksigner = _find_build_tool("apksigner.bat" if os.name == "nt" else "apksigner")
    if not aapt2 or not apksigner:
        print("SUITE NOT RUN: ground-truth-diff (aapt2 or apksigner not found)", file=sys.stderr)
        return 1

    corpus_dir = Path(
        os.environ.get("APPREADY_CORPUS_DIR", str(Path(os.environ["TEMP"]) / "appready-corpus"))
    )
    apks = sorted(corpus_dir.glob("*.apk"))
    if not apks:
        print(f"SUITE NOT RUN: ground-truth-diff (no APKs in {corpus_dir})", file=sys.stderr)
        return 1

    mismatches = 0
    for apk in apks:
        gt = _aapt2_and_apksigner_truth(apk, aapt2, apksigner)
        with tempfile.TemporaryDirectory() as td:
            ext_dir = Path(td) / "ext"
            extract_zip_to_dir(apk, ext_dir)
            ev = extract_android_evidence(ext_dir, ArtifactTypeEnum.APK, raw_apk_path=apk)
        m = ev.get("android.manifest", {})
        ev_exported = sorted(
            str(c["name"])
            for c in m.get("components", [])
            if c.get("exported") is True and c.get("name")
        )
        ev_schemes = sorted(ev.get("android.signing", {}).get("schemes", []))

        diffs: list[tuple[str, object, object]] = []
        if gt["package"] != m.get("package"):
            diffs.append(("package", gt["package"], m.get("package")))
        if gt["versionCode"] != m.get("versionCode"):
            diffs.append(("versionCode", gt["versionCode"], m.get("versionCode")))
        if gt["minSdk"] != m.get("minSdkVersion"):
            diffs.append(("minSdk", gt["minSdk"], m.get("minSdkVersion")))
        if gt["targetSdk"] != m.get("targetSdkVersion"):
            diffs.append(("targetSdk", gt["targetSdk"], m.get("targetSdkVersion")))
        if (gt["debuggable"] or False) != bool(m.get("debuggable")):
            diffs.append(("debuggable", gt["debuggable"], m.get("debuggable")))
        if gt["usesCleartextTraffic"] != m.get("usesCleartextTraffic"):
            diffs.append(
                ("usesCleartextTraffic", gt["usesCleartextTraffic"], m.get("usesCleartextTraffic"))
            )
        if gt["allowBackup"] != m.get("allowBackup"):
            diffs.append(("allowBackup", gt["allowBackup"], m.get("allowBackup")))
        if gt["permissions"] != sorted(set(m.get("permissions", []))):
            diffs.append(("permissions", len(gt["permissions"]), len(m.get("permissions", []))))  # type: ignore[arg-type]
        if gt["abis"] != sorted(ev.get("android.native_abis", [])):
            diffs.append(("abis", gt["abis"], ev.get("android.native_abis")))
        if gt["exported_components"] != ev_exported:
            diffs.append(("exported_components", gt["exported_components"], ev_exported))
        if gt["signing_schemes"] != ev_schemes:
            diffs.append(("signing_schemes", gt["signing_schemes"], ev_schemes))

        status = "MATCH" if not diffs else f"MISMATCH({len(diffs)})"
        print(f"{apk.name:52s} {status} schemes={ev_schemes} exported={len(ev_exported)}")
        for field, g, e in diffs:
            print(f"   DIFF {field}: gt={g!r} vs ev={e!r}")
        if diffs:
            mismatches += 1

    print(f"GROUND_TRUTH_SUMMARY: total={len(apks)} mismatches={mismatches}")
    return 0 if mismatches == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
