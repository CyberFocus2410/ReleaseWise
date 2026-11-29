"use client";

import { useEffect, useState } from "react";
import { apiFetch, ApiProblemError, type MeResponse, type OrgSettingsOut } from "@/lib/api-client";

export default function SettingsPage() {
  const [settings, setSettings] = useState<OrgSettingsOut | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<MeResponse>("/api/v1/me")
      .then(async (me) => {
        const org = me.organizations[0];
        if (!org) return;
        const s = await apiFetch<OrgSettingsOut>(`/api/v1/orgs/${org.org_id}/settings`);
        setSettings(s);
      })
      .catch((err: unknown) => {
        setError(
          err instanceof ApiProblemError
            ? `${err.code}: ${err.message}`
            : "Unable to load organisation settings.",
        );
      })
      .finally(() => setLoading(false));
  }, []);

  async function toggleSetting(
    field: "osv_lookup_enabled" | "ai_explanation_enabled" | "telemetry_enabled",
    nextVal: boolean,
  ) {
    if (!settings) return;
    setError(null);
    try {
      const updated = await apiFetch<OrgSettingsOut>(`/api/v1/orgs/${settings.org_id}/settings`, {
        method: "PATCH",
        body: JSON.stringify({ [field]: nextVal }),
      });
      setSettings(updated);
    } catch (err: unknown) {
      setError(err instanceof ApiProblemError ? `${err.code}: ${err.message}` : "Update failed.");
    }
  }

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Organisation Settings</h1>
      <p className="text-sm text-[var(--text-muted)]">
        External lookups (OSV), AI explanations, and telemetry default OFF until enabled.
      </p>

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
          Loading settings...
        </div>
      ) : (
        settings && (
          <div className="space-y-3 rounded-md border border-[var(--border)] bg-[var(--surface)] p-4 text-sm">
            <p>
              Artifact retention: <strong>{settings.artifact_retention_days} days</strong>
            </p>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={settings.osv_lookup_enabled}
                onChange={(e) => void toggleSetting("osv_lookup_enabled", e.target.checked)}
              />
              Enable external OSV vulnerability lookups (sends package coordinates only)
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={settings.ai_explanation_enabled}
                onChange={(e) => void toggleSetting("ai_explanation_enabled", e.target.checked)}
              />
              Enable opt-in AI explanations (allow-listed structured finding fields only)
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={settings.telemetry_enabled}
                onChange={(e) => void toggleSetting("telemetry_enabled", e.target.checked)}
              />
              Enable product telemetry
            </label>
          </div>
        )
      )}
    </div>
  );
}
