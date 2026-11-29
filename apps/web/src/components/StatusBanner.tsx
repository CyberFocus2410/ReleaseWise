"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { apiFetch, ApiProblemError, type ReadinessStatusResponse } from "@/lib/api-client";

export function StatusBanner() {
  const [status, setStatus] = useState<ReadinessStatusResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    apiFetch<ReadinessStatusResponse>("/api/v1/status")
      .then((data) => {
        if (active) {
          setStatus(data);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!active) return;
        const msg =
          err instanceof ApiProblemError
            ? `${err.code}: ${err.message}`
            : "Backend status endpoint unreachable.";
        setError(msg);
      });
    return () => {
      active = false;
    };
  }, []);

  if (error) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="border-b border-[var(--state-error)] bg-[var(--surface)] px-4 py-2 text-sm text-[var(--state-error)]"
      >
        <strong>Platform readiness unavailable:</strong> {error}{" "}
        <Link href="/status" className="underline">
          View status
        </Link>
      </div>
    );
  }

  if (!status || status.ready) {
    return null;
  }

  const paused = status.platforms
    .filter((p) => !p.available)
    .map((p) => `${p.platform} scanning paused (${p.reason ?? "unavailable"})`);

  return (
    <div
      role="status"
      aria-live="polite"
      className="border-b border-[var(--sev-medium)] bg-[var(--surface)] px-4 py-2 text-sm text-[var(--text)]"
    >
      <strong>Degraded readiness:</strong>{" "}
      {paused.length > 0 ? paused.join(" · ") : "Core dependencies unhealthy."}{" "}
      <Link href="/status" className="text-[var(--accent)] underline">
        Status details
      </Link>
    </div>
  );
}
