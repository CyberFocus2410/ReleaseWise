"use client";

import { MANDATORY_LIMITATIONS_TEXT } from "@/index";
import { CHECK_RESULT_META, SEVERITY_META, type CheckResult, type Severity } from "@/ui_meta";

export function CheckResultChip({ result }: { result: CheckResult }) {
  const meta = CHECK_RESULT_META[result];
  return (
    <span
      className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-medium"
      style={{ borderColor: meta.token, color: meta.token }}
    >
      <span aria-hidden="true">{meta.icon}</span>
      <span>{meta.label}</span>
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const meta = SEVERITY_META[severity];
  return (
    <span
      className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-semibold"
      style={{ borderColor: meta.token, color: meta.token }}
    >
      <span aria-hidden="true">{meta.icon}</span>
      <span>{meta.label}</span>
    </span>
  );
}

export function ConfidenceBadge({ confidence }: { confidence: string }) {
  return (
    <span className="inline-flex items-center rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-0.5 font-mono text-xs text-[var(--text-muted)]">
      {confidence}
    </span>
  );
}

export function LimitationsCallout() {
  return (
    <aside
      aria-label="Assessment limitations"
      className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-4 text-sm text-[var(--text-muted)]"
    >
      <p className="font-semibold text-[var(--text)]">Assessment Limitations</p>
      <p className="mt-1">{MANDATORY_LIMITATIONS_TEXT}</p>
    </aside>
  );
}
