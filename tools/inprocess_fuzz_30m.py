"""In-process seeded Hypothesis fuzzing for 5 parsers (runs 30 min each in parallel)."""

from __future__ import annotations

import argparse
import os
import random
import tempfile
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from appready_worker.engines.android import parse_axml_manifest, parse_elf_pt_load_alignment
from appready_worker.engines.ios import parse_macho_64, parse_plist_bytes
from appready_worker.intake import IntakeError, validate_and_extract_artifact

ROOT = Path(__file__).resolve().parents[1]


def _load_seed(parser: str) -> bytes:
    corpus = Path(
        os.environ.get(
            "APPREADY_CORPUS_DIR", str(Path(os.environ.get("TEMP", "/tmp")) / "appready-corpus")
        )
    )
    if parser == "axml":
        for p in sorted(corpus.glob("*.apk"))[:3]:
            with zipfile.ZipFile(p) as zf:
                if "AndroidManifest.xml" in zf.namelist():
                    return zf.read("AndroidManifest.xml")[:4096]
    elif parser == "elf":
        for p in sorted(corpus.glob("*.apk"))[:10]:
            with zipfile.ZipFile(p) as zf:
                for n in zf.namelist():
                    if n.startswith("lib/arm64-v8a/") and n.endswith(".so"):
                        return zf.read(n)[:4096]
    elif parser in ("plist", "macho"):
        ipa = ROOT / "fixtures" / "rules" / "RULE-IOS-001" / "neg.ipa"
        if ipa.is_file():
            with zipfile.ZipFile(ipa) as zf:
                target = "Info.plist" if parser == "plist" else "/App"
                for n in zf.namelist():
                    if n.endswith(target):
                        return zf.read(n)[:4096]
    elif parser == "zip":
        apk = ROOT / "fixtures" / "rules" / "RULE-AND-001" / "neg.apk"
        if apk.is_file():
            return apk.read_bytes()[:4096]
    return b"\x00" * 64


def _run_parser_worker(args: tuple[str, float]) -> tuple[str, int, float, float, int]:
    parser, duration_s = args
    seed = _load_seed(parser)
    rng = random.Random(hash(parser) ^ 0x55AA)
    execs = 0
    crashes = 0
    t0 = time.monotonic()

    def _run_one(data: bytes) -> None:
        nonlocal execs, crashes
        execs += 1
        try:
            if parser == "axml":
                parse_axml_manifest(data)
            elif parser == "plist":
                parse_plist_bytes(data)
            elif parser == "elf":
                parse_elf_pt_load_alignment(data)
            elif parser == "macho":
                parse_macho_64(data)
            else:
                with tempfile.TemporaryDirectory() as td:
                    p = Path(td) / "f.apk"
                    p.write_bytes(data)
                    validate_and_extract_artifact(
                        p, declared_filename="f.apk", extract_dir=Path(td) / "e"
                    )
        except (ValueError, IntakeError):
            pass
        except Exception:
            crashes += 1

    # Seeded Hypothesis loop: batches of 2000 examples until duration_s elapses
    @settings(
        max_examples=2000,
        suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
        deadline=None,
        database=None,
    )
    @given(
        flip_idx=st.integers(min_value=0, max_value=max(0, len(seed) - 1)),
        flip_val=st.integers(min_value=0, max_value=255),
        cut=st.integers(min_value=0, max_value=len(seed)),
        extra=st.binary(min_size=0, max_size=256),
    )
    def _batch(flip_idx: int, flip_val: int, cut: int, extra: bytes) -> None:
        if len(seed) > 0:
            b = bytearray(seed[:cut] if cut > 0 else seed)
            if b:
                b[flip_idx % len(b)] ^= flip_val
            mut = bytes(b) + extra
        else:
            mut = extra
        _run_one(mut)

    while time.monotonic() - t0 < duration_s:
        _batch()
        # Also run fast direct mutations between Hypothesis batches for throughput
        for _ in range(500):
            if time.monotonic() - t0 >= duration_s:
                break
            b = bytearray(seed)
            if b:
                b[rng.randrange(len(b))] ^= rng.randrange(1, 256)
                if rng.random() < 0.3:
                    b = b[: rng.randrange(len(b) + 1)]
            _run_one(bytes(b))

    elapsed = time.monotonic() - t0
    return parser, execs, round(elapsed, 1), round(execs / max(elapsed, 0.001), 1), crashes


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=1800.0)
    args = ap.parse_args()
    parsers = ["axml", "plist", "elf", "macho", "zip"]
    with ProcessPoolExecutor(max_workers=5) as ex:
        for p, execs, elapsed, eps, crashes in ex.map(
            _run_parser_worker, [(p, args.seconds) for p in parsers]
        ):
            print(
                f"INPROC_FUZZ {p:6s} execs={execs} elapsed_s={elapsed} "
                f"exec_per_sec={eps} crashes={crashes}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
