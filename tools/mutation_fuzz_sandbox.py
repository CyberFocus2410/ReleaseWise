"""Seeded mutation fuzzing (flip, truncate, splice) against sandbox_probe /parse."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import io
import os
import random
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRASH_DIR = ROOT / "fixtures" / "fuzz-crashes"


def _mutate(rng: random.Random, seed: bytes, alt: bytes) -> bytes:
    if not seed:
        return os.urandom(16)
    op = rng.choice(("flip", "truncate", "splice"))
    buf = bytearray(seed)
    if op == "flip":
        for _ in range(rng.randint(1, max(1, min(16, len(buf))))):
            idx = rng.randrange(len(buf))
            buf[idx] ^= 1 << rng.randrange(8)
        return bytes(buf)
    if op == "truncate":
        cut = rng.randrange(len(buf))
        return bytes(buf[:cut])
    # splice
    cut1 = rng.randrange(len(buf) + 1)
    cut2 = rng.randrange(len(alt) + 1) if alt else 0
    return bytes(buf[:cut1]) + alt[cut2:]


def _wrap_zip(entries: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return out.getvalue()


def _load_seeds(corpus_dir: Path) -> dict[str, list[bytes]]:
    seeds: dict[str, list[bytes]] = {"axml": [], "plist": [], "elf": [], "macho": [], "zip": []}
    for apk in sorted(corpus_dir.glob("*.apk"))[:5]:
        raw = apk.read_bytes()
        if len(raw) <= 3 * 1024 * 1024:
            seeds["zip"].append(raw)
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            if "AndroidManifest.xml" in zf.namelist():
                seeds["axml"].append(zf.read("AndroidManifest.xml"))
            for n in zf.namelist():
                if n.startswith("lib/arm64-v8a/") and n.endswith(".so"):
                    seeds["elf"].append(zf.read(n)[:65536])
                    break
    ipa = ROOT / "fixtures" / "rules" / "RULE-IOS-001" / "neg.ipa"
    if ipa.is_file():
        with zipfile.ZipFile(ipa) as zf:
            for n in zf.namelist():
                if n.endswith("Info.plist"):
                    seeds["plist"].append(zf.read(n))
                elif n.endswith("/App"):
                    seeds["macho"].append(zf.read(n))
    if not seeds["zip"]:
        apk_fix = ROOT / "fixtures" / "rules" / "RULE-AND-001" / "neg.apk"
        if apk_fix.is_file():
            seeds["zip"].append(apk_fix.read_bytes())
    return seeds


def _post_sandbox(
    host: str, port: int, token: str, payload: bytes, *, filename: str, mode: str, platform: str
) -> int:
    conn = http.client.HTTPConnection(host, port, timeout=40)
    try:
        conn.putrequest("POST", "/parse")
        conn.putheader("Content-Length", str(len(payload)))
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("X-Sandbox-Token", token)
        conn.putheader("X-Filename", filename)
        conn.putheader("X-Mode", mode)
        conn.putheader("X-Platform", platform)
        conn.putheader("X-Artifact-Type", "IPA" if platform == "IOS" else "APK")
        conn.endheaders()
        conn.send(payload)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def _fuzz_one(
    parser: str,
    seeds: list[bytes],
    valid_zip: bytes,
    host: str,
    port: int,
    token: str,
    duration_s: float,
) -> tuple[str, int, int, int, float]:
    rng = random.Random(hash(parser) ^ 0xA5A5)
    t0 = time.monotonic()
    cases = 0
    crashes = 0
    hangs = 0
    while time.monotonic() - t0 < duration_s:
        s1 = rng.choice(seeds) if seeds else b"\x00" * 32
        s2 = rng.choice(seeds) if seeds else b"\xff" * 32
        mut = _mutate(rng, s1, s2)
        if parser == "axml":
            payload = _wrap_zip({"AndroidManifest.xml": mut})
            fname, mode, plat = "fuzz.apk", "extract", "ANDROID"
        elif parser == "elf":
            payload = _wrap_zip(
                {"AndroidManifest.xml": b"<manifest package='f'/>", "lib/arm64-v8a/libf.so": mut}
            )
            fname, mode, plat = "fuzz.apk", "extract", "ANDROID"
        elif parser == "plist":
            payload = _wrap_zip({"Payload/App.app/Info.plist": mut})
            fname, mode, plat = "fuzz.ipa", "extract", "IOS"
        elif parser == "macho":
            payload = _wrap_zip(
                {
                    "Payload/App.app/Info.plist": b"<plist><dict/></plist>",
                    "Payload/App.app/App": mut,
                }
            )
            fname, mode, plat = "fuzz.ipa", "extract", "IOS"
        else:
            payload = mut
            fname, mode, plat = "fuzz.apk", "intake", "ANDROID"

        status = _post_sandbox(host, port, token, payload, filename=fname, mode=mode, platform=plat)
        cases += 1
        if status >= 500:
            if status == 504:
                hangs += 1
            else:
                crashes += 1
            CRASH_DIR.mkdir(parents=True, exist_ok=True)
            h = hashlib.sha256(mut).hexdigest()[:12]
            (CRASH_DIR / f"{parser}-{status}-{h}.bin").write_bytes(mut)
            # Verify next valid request still succeeds (HTTP 200)
            ok_status = _post_sandbox(
                host, port, token, valid_zip, filename="ok.apk", mode="intake", platform="ANDROID"
            )
            if ok_status != 200:
                raise RuntimeError(f"Sandbox did not recover after {status}: next={ok_status}")
    return parser, cases, crashes, hangs, round(time.monotonic() - t0, 1)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=60.0)
    ap.add_argument("--host", default=os.environ.get("APPREADY_SANDBOX_HOST", "sandbox_probe"))
    ap.add_argument(
        "--port", type=int, default=int(os.environ.get("APPREADY_SANDBOX_PORT", "9100"))
    )
    args = ap.parse_args(argv)

    token = os.environ.get("APPREADY_SANDBOX_TOKEN", "")
    if not token:
        print("SUITE NOT RUN: mutation-fuzz (APPREADY_SANDBOX_TOKEN not set)", file=sys.stderr)
        return 1

    corpus_dir = Path(
        os.environ.get(
            "APPREADY_CORPUS_DIR", str(Path(os.environ.get("TEMP", "/tmp")) / "appready-corpus")
        )
    )
    seeds = _load_seeds(corpus_dir)
    valid_zip = (ROOT / "fixtures" / "rules" / "RULE-AND-001" / "neg.apk").read_bytes()

    parsers = ["axml", "plist", "elf", "macho", "zip"]
    with ThreadPoolExecutor(max_workers=5) as ex:
        results = list(
            ex.map(
                lambda p: _fuzz_one(
                    p, seeds[p], valid_zip, args.host, args.port, token, args.seconds
                ),
                parsers,
            )
        )

    for p, cases, crashes, hangs, elapsed in results:
        print(
            f"SANDBOX_FUZZ {p:6s} cases={cases} crashes={crashes} hangs={hangs} elapsed_s={elapsed}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
