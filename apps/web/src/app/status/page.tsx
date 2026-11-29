"use client";

import { useEffect, useState } from "react";
import { apiFetch, ApiProblemError, type ReadinessStatusResponse } from "@/lib/api-client";

export default function StatusPage() {
  const [status, setStatus] = useState<ReadinessStatusResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<ReadinessStatusResponse>("/api/v1/status")
      .then((data) => {
        setStatus(data);
        setError(null);
      })
      .catch((err: unknown) => {
        setError(
          err instanceof ApiProblemError ? `${err.code}: ${err.message}` : "API unreachable.",
        );
      })
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">Platform Readiness</h1>
        <p className="text-sm text-[var(--text-muted)]">
          Live canary and dependency health. Scanning pauses automatically if verification fails.
        </p>
      </div>

      {loading ? (
        <div className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-4 text-sm">
          Checking readiness...
        </div>
      ) : error ? (
        <div
          role="alert"
          className="rounded-md border border-[var(--state-error)] bg-[var(--surface)] p-4 text-sm text-[var(--state-error)]"
        >
          {error}
        </div>
      ) : (
        status && (
          <div className="space-y-4">
            <div className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-4">
              <p className="text-sm">
                Overall ready:{" "}
                <strong
                  style={{ color: status.ready ? "var(--state-passed)" : "var(--state-error)" }}
                >
                  {status.ready ? "READY" : "PAUSED / DEGRADED"}
                </strong>
              </p>
              <p className="mt-1 text-sm">
                Rule pack loaded: <strong>{status.rulepack_loaded ? "Yes" : "No"}</strong>
              </p>
              {status.failing_components.length > 0 && (
                <p className="mt-2 font-mono text-xs text-[var(--state-error)]">
                  Failing components: {status.failing_components.join(", ")}
                </p>
              )}
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              {status.platforms.map((p) => (
                <div
                  key={p.platform}
                  className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-4"
                >
                  <h2 className="font-semibold">{p.platform}</h2>
                  <p
                    className="mt-1 text-sm font-medium"
                    style={{ color: p.available ? "var(--state-passed)" : "var(--state-error)" }}
                  >
                    {p.available ? "Available" : `Paused (${p.reason ?? "unavailable"})`}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )
      )}
    </div>
  );
}
