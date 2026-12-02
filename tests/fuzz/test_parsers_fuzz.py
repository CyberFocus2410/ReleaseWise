"""Hypothesis fuzz tests for AXML, plist, ELF, Mach-O, and zip parsers.

All parser failures must raise controlled errors (ValueError/IntakeError) or return
safely — never crash the worker with unhandled struct/memory/index errors.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from appready_worker.engines.android import parse_axml_manifest, parse_elf_pt_load_alignment
from appready_worker.engines.ios import parse_macho_64, parse_plist_bytes
from appready_worker.intake import IntakeError, validate_and_extract_artifact

_MAX_EXAMPLES = int(os.environ.get("APPREADY_FUZZ_EXAMPLES", "200"))


@settings(max_examples=_MAX_EXAMPLES, suppress_health_check=[HealthCheck.too_slow], deadline=None)
@given(data=st.binary(min_size=0, max_size=8192))
def test_fuzz_axml_parser(data: bytes) -> None:
    try:
        res = parse_axml_manifest(data)
        assert isinstance(res, dict)
    except ValueError:
        pass


@settings(max_examples=_MAX_EXAMPLES, suppress_health_check=[HealthCheck.too_slow], deadline=None)
@given(data=st.binary(min_size=0, max_size=8192))
def test_fuzz_plist_parser(data: bytes) -> None:
    try:
        res = parse_plist_bytes(data)
        assert isinstance(res, dict)
    except ValueError:
        pass


@settings(max_examples=_MAX_EXAMPLES, suppress_health_check=[HealthCheck.too_slow], deadline=None)
@given(data=st.binary(min_size=0, max_size=8192))
def test_fuzz_elf_parser(data: bytes) -> None:
    with contextlib.suppress(ValueError):
        parse_elf_pt_load_alignment(data)


@settings(max_examples=_MAX_EXAMPLES, suppress_health_check=[HealthCheck.too_slow], deadline=None)
@given(data=st.binary(min_size=0, max_size=8192))
def test_fuzz_macho_parser(data: bytes) -> None:
    try:
        res = parse_macho_64(data)
        assert isinstance(res, dict)
    except ValueError:
        pass


@settings(max_examples=_MAX_EXAMPLES, suppress_health_check=[HealthCheck.too_slow], deadline=None)
@given(data=st.binary(min_size=0, max_size=8192))
def test_fuzz_zip_intake(data: bytes) -> None:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "fuzz.apk"
        p.write_bytes(data)
        with contextlib.suppress(IntakeError):
            validate_and_extract_artifact(
                p, declared_filename="fuzz.apk", extract_dir=Path(td) / "ext"
            )


def test_replay_saved_fuzz_crashes() -> None:
    crash_dir = Path(__file__).resolve().parents[2] / "fixtures" / "fuzz-crashes"
    if not crash_dir.is_dir():
        return
    for f in sorted(crash_dir.glob("*.bin")):
        raw = f.read_bytes()
        if f.name.startswith("axml"):
            with contextlib.suppress(ValueError):
                parse_axml_manifest(raw)
        elif f.name.startswith("plist"):
            with contextlib.suppress(ValueError):
                parse_plist_bytes(raw)
        elif f.name.startswith("elf"):
            with contextlib.suppress(ValueError):
                parse_elf_pt_load_alignment(raw)
        elif f.name.startswith("macho"):
            with contextlib.suppress(ValueError):
                parse_macho_64(raw)
    for f in sorted(crash_dir.glob("*.apk")):
        with tempfile.TemporaryDirectory() as td, contextlib.suppress(IntakeError):
            validate_and_extract_artifact(
                f, declared_filename=f.name, extract_dir=Path(td) / "ext"
            )
