"""Canonical JSON, HTML, and PDF report renderer (FR-REP-001..006, Design.md §8.3, §10)."""

from __future__ import annotations

import html
import json
from dataclasses import dataclass

from appready_api.enums import CheckResultEnum, ScanStatusEnum, SeverityEnum

MANDATORY_LIMITATIONS_BLOCK = (
    "AppReady is an independent pre-release assessment. It is not affiliated with or endorsed "
    "by Google or Apple, is not an official store review, and cannot guarantee approval or "
    "detect every rejection reason. Static analysis shows what is present in the package; it "
    "does not prove runtime behaviour. A check marked \"Passed\" means only that this check "
    "found no issue under its stated conditions. Items marked \"Not assessed\" were not "
    "evaluated and need your verification."
)


@dataclass(frozen=True)
class ReportSummaryCounts:
    critical_findings: int
    warnings: int
    passed_checks: int
    not_assessed: int


@dataclass(frozen=True)
class ReportSnapshot:
    project_name: str
    build_sha256: str
    platform: str
    artifact_type: str
    scan_status: ScanStatusEnum
    rule_pack_version: str
    engine_versions: dict[str, str]
    canary_status: str
    counts: ReportSummaryCounts
    findings: list[dict[str, str]]
    limitations: str = MANDATORY_LIMITATIONS_BLOCK


def build_summary_counts(
    check_results: list[tuple[CheckResultEnum, SeverityEnum | None]],
) -> ReportSummaryCounts:
    """Compute the four canonical summary categories (FR-REP-002, DEC-005)."""
    critical = 0
    warnings = 0
    passed = 0
    not_assessed = 0
    for res, sev in check_results:
        if res is CheckResultEnum.PASSED:
            passed += 1
        elif res in (CheckResultEnum.NOT_ASSESSED, CheckResultEnum.ERROR):
            not_assessed += 1
        elif res is CheckResultEnum.FAILED:
            if sev in (SeverityEnum.CRITICAL, SeverityEnum.HIGH):
                critical += 1
            else:
                warnings += 1
    return ReportSummaryCounts(
        critical_findings=critical,
        warnings=warnings,
        passed_checks=passed,
        not_assessed=not_assessed,
    )


def render_report_json(snapshot: ReportSnapshot) -> str:
    payload = {
        "project_name": snapshot.project_name,
        "build_sha256": snapshot.build_sha256,
        "platform": snapshot.platform,
        "artifact_type": snapshot.artifact_type,
        "scan_status": snapshot.scan_status.value,
        "rule_pack_version": snapshot.rule_pack_version,
        "engine_versions": snapshot.engine_versions,
        "canary_status": snapshot.canary_status,
        "summary": {
            "critical_findings": snapshot.counts.critical_findings,
            "warnings": snapshot.counts.warnings,
            "passed_checks": snapshot.counts.passed_checks,
            "not_assessed": snapshot.counts.not_assessed,
        },
        "findings": snapshot.findings,
        "limitations": MANDATORY_LIMITATIONS_BLOCK,
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def render_report_html(snapshot: ReportSnapshot) -> str:
    c = snapshot.counts
    rows = "\n".join(
        f"<tr><td>{html.escape(f.get('rule_id', ''))}</td>"
        f"<td>{html.escape(f.get('severity', ''))}</td>"
        f"<td>{html.escape(f.get('confidence', ''))}</td>"
        f"<td>{html.escape(f.get('title', ''))}</td></tr>"
        for f in snapshot.findings
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{html.escape(snapshot.project_name)} — AppReady Report</title></head><body>"
        f"<h1>{html.escape(snapshot.project_name)} ({html.escape(snapshot.platform)})</h1>"
        f"<p>Status: <strong>{html.escape(snapshot.scan_status.value)}</strong> | "
        f"Rule pack: {html.escape(snapshot.rule_pack_version)} | "
        f"Canary: {html.escape(snapshot.canary_status)}</p>"
        "<ul>"
        f"<li>Critical findings: <span data-count='critical'>{c.critical_findings}</span></li>"
        f"<li>Warnings: <span data-count='warnings'>{c.warnings}</span></li>"
        f"<li>Passed checks: <span data-count='passed'>{c.passed_checks}</span></li>"
        f"<li>Not assessed: <span data-count='not_assessed'>{c.not_assessed}</span></li>"
        "</ul>"
        f"<table><thead><tr><th>Rule</th><th>Severity</th><th>Confidence</th>"
        f"<th>Title</th></tr></thead><tbody>{rows}</tbody></table>"
        f"<aside aria-label='Limitations'><p>{html.escape(MANDATORY_LIMITATIONS_BLOCK)}</p></aside>"
        "</body></html>"
    )


def render_report_pdf_bytes(snapshot: ReportSnapshot) -> bytes:
    """Render a deterministic PDF 1.4 document from the canonical ReportSnapshot."""
    c = snapshot.counts
    lines = [
        f"AppReady AI Report - {snapshot.project_name} ({snapshot.platform})",
        f"Status: {snapshot.scan_status.value} | Pack: {snapshot.rule_pack_version}",
        f"Critical findings: {c.critical_findings} | Warnings: {c.warnings} | "
        f"Passed checks: {c.passed_checks} | Not assessed: {c.not_assessed}",
        f"Limitations: {MANDATORY_LIMITATIONS_BLOCK}",
    ]
    text_ops = "\n".join(
        f"BT /F1 10 Tf 40 {750 - i * 16} Td ({line.replace('(', '[').replace(')', ']')}) Tj ET"
        for i, line in enumerate(lines)
    ).encode("latin-1", errors="replace")

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        (
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n"
        ),
        (
            f"4 0 obj << /Length {len(text_ops)} >> stream\n".encode("ascii")
            + text_ops
            + b"\nendstream endobj\n"
        ),
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)
