"""Deterministic Android parsers (ELF 16KB alignment, secret masking, manifest/NSC/signing)."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Provider-specific high-precision secret patterns (FR-AND-009, T-07)
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\s+[A-Za-z0-9+/=]{16,}"),
    ),
    (
        "generic_api_token",
        re.compile(r"(?i)(?:api_key|secret_key|auth_token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{16,})"),
    ),
)


def mask_secret(value: str) -> str:
    """Mask secret at write time: keep first 2 and last 2 characters (T-07, memory.md §8)."""
    if len(value) <= 6:
        return "***"
    return f"{value[:2]}***{value[-2:]}"


@dataclass(frozen=True)
class ElfAlignmentResult:
    is_64bit: bool
    min_pt_load_align: int | None


def parse_elf_pt_load_alignment(data: bytes) -> ElfAlignmentResult:
    """Parse ELF64/ELF32 header and return minimum PT_LOAD p_align (RULE-AND-002)."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Not a valid ELF binary")
    ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = data[5]  # 1 = little-endian, 2 = big-endian
    endian = "<" if ei_data == 1 else ">"
    if ei_class != 2:
        return ElfAlignmentResult(is_64bit=False, min_pt_load_align=None)

    # ELF64 header: e_phoff at 32 (Q), e_phentsize at 54 (H), e_phnum at 56 (H)
    e_phoff = struct.unpack_from(f"{endian}Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", data, 54)
    min_align: int | None = None
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if off + 56 > len(data):
            break
        # Elf64_Phdr: p_type (I) at 0, p_align (Q) at 48
        p_type = struct.unpack_from(f"{endian}I", data, off)[0]
        p_align = struct.unpack_from(f"{endian}Q", data, off + 48)[0]
        if p_type == 1:  # PT_LOAD
            min_align = p_align if min_align is None else min(min_align, p_align)
    return ElfAlignmentResult(is_64bit=True, min_pt_load_align=min_align)


def scan_bytes_for_secrets(location: str, content: bytes) -> list[dict[str, str]]:
    """Scan text/binary bytes for known secret patterns, returning masked excerpts."""
    text = content.decode("utf-8", errors="ignore")
    hits: list[dict[str, str]] = []
    for kind, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(1) if match.lastindex else match.group(0)
            hits.append(
                {
                    "kind": kind,
                    "location": location,
                    "excerpt": mask_secret(raw),
                }
            )
    return hits


def _read_utf8_len(data: bytes, offset: int) -> tuple[int, int]:
    val = data[offset]
    if val & 0x80:
        val = ((val & 0x7F) << 8) | data[offset + 1]
        return val, offset + 2
    return val, offset + 1


def _read_utf16_len(data: bytes, offset: int) -> tuple[int, int]:
    val = struct.unpack_from("<H", data, offset)[0]
    if val & 0x8000:
        val = ((val & 0x7FFF) << 16) | struct.unpack_from("<H", data, offset + 2)[0]
        return val, offset + 4
    return val, offset + 2


def parse_axml_manifest(data: bytes) -> dict[str, Any]:
    """Parse Android Binary XML (AXML) AndroidManifest.xml into a normalized dict."""
    if len(data) < 8:
        return {}
    chunk_type, hdr_size, total_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != 0x0003:  # RES_XML_TYPE
        return {}

    strings: list[str] = []
    pos = hdr_size
    limit = min(total_size, len(data))

    manifest_info: dict[str, Any] = {
        "components": [],
        "https_browsable_links": [],
        "permissions": [],
    }
    current_component: dict[str, Any] | None = None
    in_intent_filter = False
    filter_has_https = False
    filter_has_browsable = False
    filter_has_main = False
    filter_has_launcher = False
    filter_auto_verify = False

    while pos + 8 <= limit:
        ctype, _chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > limit:
            break

        if ctype == 0x0001 and pos + 28 <= limit:  # RES_STRING_POOL_TYPE
            scount, _stcount, flags, str_start, _styles_start = struct.unpack_from(
                "<IIIII", data, pos + 8
            )
            is_utf8 = bool(flags & (1 << 8))
            chunk_end = pos + csize
            max_offsets = max(0, (chunk_end - (pos + 28)) // 4)
            offsets = [
                struct.unpack_from("<I", data, pos + 28 + i * 4)[0]
                for i in range(min(scount, max_offsets))
            ]
            base = pos + str_start
            for off in offsets:
                sp = base + off
                if sp < pos or sp + 2 > chunk_end:
                    strings.append("")
                    continue
                if is_utf8:
                    _u16len, sp = _read_utf8_len(data, sp)
                    if sp + 2 > chunk_end:
                        strings.append("")
                        continue
                    bytelen, sp = _read_utf8_len(data, sp)
                    strings.append(
                        data[sp : min(sp + bytelen, chunk_end)].decode("utf-8", errors="replace")
                    )
                else:
                    charlen, sp = _read_utf16_len(data, sp)
                    strings.append(
                        data[sp : min(sp + charlen * 2, chunk_end)].decode(
                            "utf-16le", errors="replace"
                        )
                    )

        elif ctype == 0x0102 and pos + 36 <= limit:  # RES_XML_START_ELEMENT_TYPE
            name_idx = struct.unpack_from("<I", data, pos + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + 24)
            tag = strings[name_idx] if name_idx < len(strings) else ""

            attrs: dict[str, Any] = {}
            apos = pos + 16 + attr_start
            for _ in range(attr_count):
                if apos + attr_size > pos + csize or apos + 20 > pos + csize:
                    break
                _ns, aname_idx, _raw_idx, _tsize, _res0, dtype, dval = struct.unpack_from(
                    "<IIIHBBI", data, apos
                )
                aname = strings[aname_idx] if aname_idx < len(strings) else ""
                if dtype == 0x03:  # TYPE_STRING
                    attrs[aname] = strings[dval] if dval < len(strings) else ""
                elif dtype in (0x10, 0x11):  # TYPE_INT_DEC / HEX
                    attrs[aname] = int(dval)
                elif dtype == 0x12:  # TYPE_INT_BOOLEAN
                    attrs[aname] = dval != 0
                apos += attr_size

            if tag == "manifest":
                if "package" in attrs:
                    manifest_info["package"] = attrs["package"]
                if "versionCode" in attrs:
                    manifest_info["versionCode"] = attrs["versionCode"]
            elif tag in ("uses-permission", "uses-permission-sdk-23"):
                pname = attrs.get("name")
                if isinstance(pname, str) and pname and pname not in manifest_info["permissions"]:
                    manifest_info["permissions"].append(pname)
            elif tag == "uses-sdk":
                if "targetSdkVersion" in attrs:
                    manifest_info["targetSdkVersion"] = attrs["targetSdkVersion"]
                if "minSdkVersion" in attrs:
                    manifest_info["minSdkVersion"] = attrs["minSdkVersion"]
            elif tag == "application":
                for k in (
                    "debuggable",
                    "usesCleartextTraffic",
                    "allowBackup",
                    "dataExtractionRules",
                    "fullBackupContent",
                ):
                    if k in attrs:
                        manifest_info[k] = attrs[k]
            elif tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                current_component = {
                    "type": tag,
                    "name": attrs.get("name"),
                    "exported": attrs.get("exported"),
                    "permission": attrs.get("permission"),
                }
                manifest_info["components"].append(current_component)
            elif tag == "intent-filter":
                in_intent_filter = True
                filter_has_https = False
                filter_has_browsable = False
                filter_has_main = False
                filter_has_launcher = False
                filter_auto_verify = bool(attrs.get("autoVerify", False))
            elif in_intent_filter and tag == "action":
                if attrs.get("name") == "android.intent.action.MAIN":
                    filter_has_main = True
            elif in_intent_filter and tag == "data":
                if attrs.get("scheme") == "https":
                    filter_has_https = True
            elif in_intent_filter and tag == "category":
                cname = attrs.get("name")
                if cname == "android.intent.category.BROWSABLE":
                    filter_has_browsable = True
                elif cname == "android.intent.category.LAUNCHER":
                    filter_has_launcher = True

        elif ctype == 0x0103 and pos + 24 <= limit:  # RES_XML_END_ELEMENT_TYPE
            name_idx = struct.unpack_from("<I", data, pos + 20)[0]
            tag = strings[name_idx] if name_idx < len(strings) else ""
            if tag == "intent-filter" and in_intent_filter:
                if filter_has_https and filter_has_browsable:
                    manifest_info["https_browsable_links"].append(
                        {"autoVerify": filter_auto_verify}
                    )
                if filter_has_main and filter_has_launcher and current_component is not None:
                    current_component["is_launcher"] = True
                in_intent_filter = False
            elif tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                current_component = None

        pos += csize

    perms = manifest_info["permissions"]
    if (
        "android.permission.WRITE_EXTERNAL_STORAGE" in perms
        and "android.permission.READ_EXTERNAL_STORAGE" not in perms
    ):
        perms.append("android.permission.READ_EXTERNAL_STORAGE")

    return manifest_info


def detect_apk_signing_schemes(
    raw_apk_path: Path | None, extract_dir: Path, *, min_sdk: int | None = None
) -> list[str]:
    """Detect active APK signing schemes (v1 JAR, v2, v3, v3.1) matching apksigner/minSdk."""
    schemes: list[str] = []
    has_v1_cert = any(
        p.suffix.upper() in {".RSA", ".DSA", ".EC"} for p in extract_dir.glob("META-INF/*")
    )
    has_v1 = has_v1_cert and (extract_dir / "META-INF" / "MANIFEST.MF").exists()
    block_schemes: list[str] = []
    if raw_apk_path is not None and raw_apk_path.is_file():
        data = raw_apk_path.read_bytes()
        eocd = data.rfind(b"PK\x05\x06")
        if eocd != -1 and eocd + 20 <= len(data):
            cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
            if (
                32 <= cd_offset <= len(data)
                and data[cd_offset - 16 : cd_offset] == b"APK Sig Block 42"
            ):
                block_size_end = struct.unpack_from("<Q", data, cd_offset - 24)[0]
                block_start = cd_offset - 8 - block_size_end
                if block_start >= 0 and block_start + 8 <= cd_offset - 24:
                    pos = block_start + 8
                    end = cd_offset - 24
                    scheme_ids = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
                    while pos + 12 <= end:
                        pair_len = struct.unpack_from("<Q", data, pos)[0]
                        if pair_len < 4 or pos + 8 + pair_len > end:
                            break
                        pair_id = struct.unpack_from("<I", data, pos + 8)[0]
                        if pair_id in scheme_ids and scheme_ids[pair_id] not in block_schemes:
                            block_schemes.append(scheme_ids[pair_id])
                        pos += 8 + pair_len

    # Match apksigner minSdkVersion rules: v3 supersedes v1/v2 on API >= 28;
    # v2/v3 supersedes v1 on API >= 24.
    if min_sdk is not None and min_sdk >= 28 and "v3" in block_schemes:
        schemes = [s for s in block_schemes if s in {"v3", "v3.1"}]
    elif min_sdk is not None and min_sdk >= 24 and block_schemes:
        schemes = list(block_schemes)
    else:
        if has_v1:
            schemes.append("v1")
        schemes.extend(block_schemes)
    return sorted(schemes)
