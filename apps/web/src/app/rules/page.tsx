"use client";

import { useEffect, useState } from "react";
import { SeverityBadge } from "@/components/Badges";
import { apiFetch, ApiProblemError, type RuleMetadataOut } from "@/lib/api-client";
import type { Severity } from "@/ui_meta";

export default function RulesPage() {
  const [rules, setRules] = useState<RuleMetadataOut[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<RuleMetadataOut[]>("/api/v1/rules")
      .then((data) => setRules(data))
      .catch((err: unknown) => {
        setError(
          err instanceof ApiProblemError
            ? `${err.code}: ${err.message}`
            : "Unable to load rule catalogue.",
        );
      })
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold">Rule Catalogue</h1>
        <p className="text-sm text-[var(--text-muted)]">
          Effective-dated, source-linked rules. Rules marked DRAFT_BLOCKED do not execute.
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded border border-[var(--state-error)] bg-[var(--surface)] p-3 text-sm text-[var(--state-error)]"
        >
          {error}
        </div>
      )}

      {loading ? (
        <div className="rounded border border-[var(--border)] bg-[var(--surface)] p-4 text-sm">
          Loading rules...
        </div>
      ) : rules.length === 0 ? (
        <div className="rounded border border-[var(--border)] bg-[var(--surface)] p-4 text-sm text-[var(--text-muted)]">
          No rules loaded in the active Rule Pack.
        </div>
      ) : (
        <div className="overflow-x-auto rounded border border-[var(--border)]">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-[var(--border)] bg-[var(--surface)]">
              <tr>
                <th className="px-3 py-2">Rule ID</th>
                <th className="px-3 py-2">Platform</th>
                <th className="px-3 py-2">Severity</th>
                <th className="px-3 py-2">Status</th>
                <th className="px-3 py-2">Effective From</th>
                <th className="px-3 py-2">Last Verified</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id} className="border-b border-[var(--border)]">
                  <td className="px-3 py-2 font-mono">{r.id}</td>
                  <td className="px-3 py-2">{r.platform}</td>
                  <td className="px-3 py-2">
                    <SeverityBadge severity={r.severity_default as Severity} />
                  </td>
                  <td className="px-3 py-2 font-mono text-xs">{r.status}</td>
                  <td className="px-3 py-2 font-mono text-xs">{r.effective_from ?? "—"}</td>
                  <td className="px-3 py-2 font-mono text-xs">
                    {r.last_verified_at}
                    {r.stale && <span className="ml-2 text-[var(--sev-medium)]">(Stale)</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
