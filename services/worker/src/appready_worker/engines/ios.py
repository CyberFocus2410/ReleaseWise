"""Deterministic iOS parsers (Info.plist, PrivacyInfo.xcprivacy, Mach-O headers/encryption)."""

from __future__ import annotations

import plistlib
import struct
from dataclasses import dataclass
from typing import Any

# Mach-O constants
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
MH_PIE = 0x200000
LC_LOAD_DYLIB = 0xC
LC_ENCRYPTION_INFO_64 = 0x2C

REQUIRED_PRIVACY_MANIFEST_KEYS = frozenset(
    {
        "NSPrivacyTracking",
        "NSPrivacyTrackingDomains",
        "NSPrivacyCollectedDataTypes",
        "NSPrivacyAccessedAPITypes",
    }
)


@dataclass(frozen=True)
class MachOInfo:
    is_64bit: bool
    is_encrypted: bool
    has_pie: bool
    linked_dylibs: tuple[str, ...]


def parse_plist_bytes(data: bytes) -> dict[str, Any]:
    """Parse XML or binary plist bytes. Raises ValueError on malformed plist."""
    try:
        parsed = plistlib.loads(data)
    except Exception as exc:
        raise ValueError(f"Malformed plist: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Top-level plist must be a dictionary")
    return {str(k): v for k, v in parsed.items()}


def validate_privacy_manifest(data: bytes) -> list[str]:
    """Validate PrivacyInfo.xcprivacy structure and return list of schema errors."""
    parsed = parse_plist_bytes(data)
    errors: list[str] = []
    unknown = set(parsed.keys()) - REQUIRED_PRIVACY_MANIFEST_KEYS
    if unknown:
        errors.append(f"Unknown keys: {', '.join(sorted(unknown))}")
    if "NSPrivacyTracking" in parsed and not isinstance(parsed["NSPrivacyTracking"], bool):
        errors.append("NSPrivacyTracking must be boolean")
    for list_key in (
        "NSPrivacyTrackingDomains",
        "NSPrivacyCollectedDataTypes",
        "NSPrivacyAccessedAPITypes",
    ):
        if list_key in parsed and not isinstance(parsed[list_key], list):
            errors.append(f"{list_key} must be an array")
    return errors


def parse_macho_64(data: bytes) -> MachOInfo:
    """Parse 64-bit Mach-O header and load commands (PIE, FairPlay cryptid, dylibs)."""
    if len(data) < 32:
        raise ValueError("Truncated Mach-O header")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == MH_MAGIC_64:
        endian = "<"
    elif magic == MH_CIGAM_64:
        endian = ">"
    else:
        raise ValueError("Unsupported or non-64-bit Mach-O magic")

    # mach_header_64: magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved
    _magic, _cputype, _cpusub, _ftype, ncmds, _sizeofcmds, flags, _res = struct.unpack_from(
        f"{endian}IiiIIIII", data, 0
    )
    has_pie = bool(flags & MH_PIE)
    is_encrypted = False
    dylibs: list[str] = []

    offset = 32
    for _ in range(ncmds):
        if offset + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, offset)
        if cmdsize < 8 or offset + cmdsize > len(data):
            break
        if cmd == LC_ENCRYPTION_INFO_64 and cmdsize >= 24:
            # cryptoff(I), cryptsize(I), cryptid(I) at offset+8..+20
            _coff, _csize, cryptid = struct.unpack_from(f"{endian}III", data, offset + 8)
            if cryptid != 0:
                is_encrypted = True
        elif cmd == LC_LOAD_DYLIB and cmdsize >= 24:
            str_off = struct.unpack_from(f"{endian}I", data, offset + 8)[0]
            if str_off < cmdsize:
                raw_name = data[offset + str_off : offset + cmdsize].split(b"\x00", 1)[0]
                dylibs.append(raw_name.decode("utf-8", errors="replace"))
        offset += cmdsize

    return MachOInfo(
        is_64bit=True,
        is_encrypted=is_encrypted,
        has_pie=has_pie,
        linked_dylibs=tuple(dylibs),
    )
