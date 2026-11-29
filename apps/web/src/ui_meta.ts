/**
 * Canonical CheckResult & Severity rendering metadata (Design.md §6.4, NF-8).
 * Colour is never the sole signal: every state pairs icon + text + token.
 */
export type CheckResult = "PASSED" | "FAILED" | "NOT_ASSESSED" | "NOT_APPLICABLE" | "ERROR";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type SurfaceState =
  "loading" | "empty" | "error" | "degraded" | "partial" | "stale" | "not_found" | "ready";

export const CHECK_RESULT_META: Record<
  CheckResult,
  { label: string; icon: string; token: string }
> = {
  PASSED: { label: "Passed", icon: "✓", token: "var(--state-passed)" },
  FAILED: { label: "Finding", icon: "▲", token: "var(--sev-high)" },
  NOT_ASSESSED: { label: "Not assessed", icon: "⊘", token: "var(--state-notassessed)" },
  NOT_APPLICABLE: { label: "Not applicable", icon: "—", token: "var(--text-muted)" },
  ERROR: { label: "Error", icon: "✕", token: "var(--state-error)" },
};

export const SEVERITY_META: Record<Severity, { label: string; icon: string; token: string }> = {
  CRITICAL: { label: "Critical", icon: "■", token: "var(--sev-critical)" },
  HIGH: { label: "High", icon: "▲", token: "var(--sev-high)" },
  MEDIUM: { label: "Medium", icon: "●", token: "var(--sev-medium)" },
  LOW: { label: "Low", icon: "◆", token: "var(--sev-low)" },
  INFO: { label: "Info", icon: "○", token: "var(--sev-info)" },
};
