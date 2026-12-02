"""Download/verify MANIFEST.json corpus APKs, run active rules, and export fp-review.csv."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import sys
import tempfile
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

from appready_api.enums import ArtifactTypeEnum, CheckResultEnum, PlatformEnum
from appready_rule_engine.executor import execute_rule
from appready_rule_engine.models import RuleEvalContext
from appready_rule_engine.registry import EVALUATOR_REGISTRY
from appready_rulepack.catalog import build_default_rules
from appready_worker.extractor import extract_android_evidence, extract_zip_to_dir

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "fixtures" / "corpus" / "MANIFEST.json"
FP_CSV_PATH = ROOT / "fixtures" / "corpus" / "fp-review.csv"


def _ensure_apk(entry: dict[str, object], corpus_dir: Path) -> Path:
    fname = str(entry["filename"])
    dest = corpus_dir / fname
    expected_sha = str(entry["sha256"])
    if not dest.is_file():
        url = str(entry["source_url"])
        urllib.request.urlretrieve(url, dest)
    actual_sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    if actual_sha != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch for {fname}: {actual_sha} != {expected_sha}")
    return dest


def _process_one(
    entry: dict[str, object], corpus_dir: Path, rules: list[object]
) -> tuple[str, bool, list[tuple[str, str, str, str]]]:
    fw = str(entry["framework"])
    apk = _ensure_apk(entry, corpus_dir)
    failed_rows: list[tuple[str, str, str, str]] = []
    with tempfile.TemporaryDirectory() as td:
        ext_dir = Path(td) / "ext"
        extract_zip_to_dir(apk, ext_dir)
        ev = extract_android_evidence(ext_dir, ArtifactTypeEnum.APK, raw_apk_path=apk)
        parse_ok = bool(ev.get("android.manifest", {}).get("package"))
        ctx = RuleEvalContext(
            PlatformEnum.ANDROID,
            ArtifactTypeEnum.APK,
            ev,
            {"form_factor": "PHONE_TABLET", "osv_lookup_enabled": False},
            date(2026, 12, 2),
        )
        for r in rules:
            out = execute_rule(r, ctx, EVALUATOR_REGISTRY[r.evaluator_id])  # type: ignore[attr-defined]
            if out.result is CheckResultEnum.FAILED:
                ev_str = "; ".join(f"{e.location}={e.value}" for e in out.evidence) or out.summary
                agent_lbl = (
                    "TP (real manifest/config state)"
                    if r.id in {"RULE-AND-001", "RULE-AND-003", "RULE-AND-006", "RULE-AND-013"}  # type: ignore[attr-defined]
                    else "NEEDS_REVIEW"
                )
                failed_rows.append((apk.name, r.id, ev_str, agent_lbl))  # type: ignore[attr-defined]
    return fw, parse_ok, failed_rows


def main() -> int:
    if not MANIFEST_PATH.is_file():
        print(f"SUITE NOT RUN: corpus (missing {MANIFEST_PATH})", file=sys.stderr)
        return 1
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    entries: list[dict[str, object]] = manifest["android_apks"]
    corpus_dir = Path(
        os.environ.get("APPREADY_CORPUS_DIR", str(Path(os.environ["TEMP"]) / "appready-corpus"))
    )
    corpus_dir.mkdir(parents=True, exist_ok=True)
    rules = [
        r
        for r in build_default_rules()
        if r.status == "ACTIVE" and r.platform.value in ("ANDROID", "CROSS")
    ]

    fw_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"apps": 0, "parse_ok": 0, "failed_checks": 0}
    )
    all_failed: list[tuple[str, str, str, str]] = []
    try:
        with ThreadPoolExecutor(max_workers=4) as ex:
            results = list(ex.map(lambda e: _process_one(e, corpus_dir, rules), entries))
    except Exception as exc:
        print(f"SUITE NOT RUN: corpus ({exc})", file=sys.stderr)
        return 1

    for fw, parse_ok, rows in results:
        fw_stats[fw]["apps"] += 1
        if parse_ok:
            fw_stats[fw]["parse_ok"] += 1
        fw_stats[fw]["failed_checks"] += len(rows)
        all_failed.extend(rows)

    all_failed.sort()
    with FP_CSV_PATH.open("w", newline="", encoding="utf-8") as fp:
        w = csv.writer(fp)
        w.writerow(["app", "rule", "evidence", "agent_label", "human_label"])
        for app, rule_id, ev_str, agent_lbl in all_failed:
            w.writerow([app, rule_id, ev_str, agent_lbl, ""])

    print(f"CORPUS_RUN: apps={len(entries)} total_failed={len(all_failed)} csv={FP_CSV_PATH}")
    for fw, st in sorted(fw_stats.items()):
        print(
            f"  framework={fw:12s} apps={st['apps']} "
            f"parse_ok={st['parse_ok']} failed_checks={st['failed_checks']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
