"use client";

import { useParams, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import {
  CheckResultChip,
  ConfidenceBadge,
  LimitationsCallout,
  SeverityBadge,
} from "@/components/Badges";
import {
  apiFetch,
  ApiProblemError,
  type BuildListResponse,
  type CompareOut,
  type FindingOut,
  type ProjectOut,
} from "@/lib/api-client";
import type { CheckResult, Severity } from "@/ui_meta";

interface ScanOut {
  id: string;
  build_id: string;
  status: string;
  canary_snapshot?: Record<string, string>;
  started_at: string;
  finished_at: string | null;
}

interface CheckOut {
  id: string;
  rule_id: string;
  rule_version: number;
  result: CheckResult;
  reason_code: string | null;
  error_code: string | null;
  applicable_condition: string | null;
}

interface ReportOut {
  id: string;
  format: string;
  checksum: string;
  content_preview: string | null;
}

interface DeclarationOut {
  id: string;
  version: number;
  form_factor: string | null;
  privacy_policy_url: string | null;
}

type WorkspaceTab = "findings" | "coverage" | "compare" | "declarations";

async function sha256Hex(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export default function ProjectWorkspacePage() {
  const params = useParams<{ id: string }>();
  const searchParams = useSearchParams();
  const orgId = searchParams.get("org_id") ?? "";
  const projectId = params.id;

  const [project, setProject] = useState<ProjectOut | null>(null);
  const [builds, setBuilds] = useState<BuildListResponse["items"]>([]);
  const [scans, setScans] = useState<ScanOut[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>("");
  const [checks, setChecks] = useState<CheckOut[]>([]);
  const [findings, setFindings] = useState<FindingOut[]>([]);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("findings");

  const [selectedFinding, setSelectedFinding] = useState<FindingOut | null>(null);
  const [nextStatus, setNextStatus] = useState<string>("OPEN");
  const [statusReason, setStatusReason] = useState<string>("");
  const [statusSaving, setStatusSaving] = useState(false);
  const [aiResult, setAiResult] = useState<{
    status: string;
    reason?: string;
    curated_remediation: string[];
  } | null>(null);
  const [aiLoading, setAiLoading] = useState(false);

  const [formFactor, setFormFactor] = useState<string>("PHONE_TABLET");
  const [privacyUrl, setPrivacyUrl] = useState<string>("");
  const [declId, setDeclId] = useState<string | null>(null);
  const [declSavedMsg, setDeclSavedMsg] = useState<string | null>(null);

  const [baseScanId, setBaseScanId] = useState<string>("");
  const [headScanId, setHeadScanId] = useState<string>("");
  const [compareResult, setCompareResult] = useState<CompareOut | null>(null);

  const [reportPreview, setReportPreview] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [uploadMsg, setUploadMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadAll = useCallback(async () => {
    if (!orgId) return;
    const [p, b, s, f] = await Promise.all([
      apiFetch<ProjectOut>(`/api/v1/projects/${projectId}?org_id=${orgId}`),
      apiFetch<BuildListResponse>(`/api/v1/projects/${projectId}/builds?org_id=${orgId}`),
      apiFetch<ScanOut[]>(`/api/v1/projects/${projectId}/scans?org_id=${orgId}`),
      apiFetch<FindingOut[]>(`/api/v1/projects/${projectId}/findings?org_id=${orgId}`),
    ]);
    setProject(p);
    setBuilds(b.items);
    setScans(s);
    setFindings(f);

    const activeScan = s.find((x) => x.id === selectedScanId) ?? s[0];
    if (activeScan) {
      if (!selectedScanId) setSelectedScanId(activeScan.id);
      const ch = await apiFetch<CheckOut[]>(
        `/api/v1/scans/${activeScan.id}/checks?org_id=${orgId}`,
      );
      setChecks(ch);
    } else {
      setChecks([]);
    }

    if (s.length >= 2 && !baseScanId && !headScanId) {
      setHeadScanId(s[0]?.id ?? "");
      setBaseScanId(s[1]?.id ?? "");
    }
  }, [orgId, projectId, selectedScanId, baseScanId, headScanId]);

  useEffect(() => {
    if (!orgId) {
      setError("authz.not_found: Missing org_id query parameter.");
      setLoading(false);
      return;
    }
    loadAll()
      .catch((err: unknown) => {
        setError(
          err instanceof ApiProblemError
            ? `${err.code}: ${err.message}`
            : "Failed to load project.",
        );
      })
      .finally(() => setLoading(false));
  }, [loadAll, orgId]);

  useEffect(() => {
    const hasPendingBuild = builds.some(
      (b) => b.status === "UPLOADING" || b.status === "VALIDATING",
    );
    const hasPendingScan = scans.some(
      (s) => s.status === "QUEUED" || s.status === "VALIDATING" || s.status === "RUNNING",
    );
    if (!hasPendingBuild && !hasPendingScan) {
      if (uploadMsg && uploadMsg.startsWith("Upload complete")) {
        setUploadMsg(null);
      }
      return;
    }
    const timer = setInterval(() => {
      void loadAll();
    }, 2000);
    return () => clearInterval(timer);
  }, [builds, scans, loadAll, uploadMsg]);

  async function handleFileUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file || !orgId) return;
    setError(null);
    setUploadMsg("Computing SHA-256 and creating upload session...");
    try {
      const hash = await sha256Hex(file);
      const session = await apiFetch<{
        build_id: string;
        presigned_put_url: string;
      }>(`/api/v1/projects/${projectId}/uploads?org_id=${orgId}`, {
        method: "POST",
        body: JSON.stringify({
          filename: file.name,
          size_bytes: file.size,
          sha256: hash,
        }),
      });
      setUploadMsg("Uploading artifact to quarantine storage...");
      const putRes = await fetch(session.presigned_put_url, {
        method: "PUT",
        body: file,
      });
      if (!putRes.ok) {
        throw new Error(`Storage upload failed (${putRes.status})`);
      }
      setUploadMsg("Enqueueing intake validation...");
      await apiFetch(`/api/v1/uploads/${session.build_id}/complete?org_id=${orgId}`, {
        method: "POST",
      });
      setUploadMsg("Upload complete; validating artifact in worker...");
      await loadAll();
    } catch (err: unknown) {
      setUploadMsg(null);
      setError(err instanceof ApiProblemError ? `${err.code}: ${err.message}` : String(err));
    }
  }

  async function handleSaveDeclarations(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setDeclSavedMsg(null);
    try {
      const res = await apiFetch<DeclarationOut>(
        `/api/v1/projects/${projectId}/declarations?org_id=${orgId}`,
        {
          method: "PUT",
          body: JSON.stringify({
            form_factor: formFactor || null,
            privacy_policy_url: privacyUrl.trim() || null,
          }),
        },
      );
      setDeclId(res.id);
      setDeclSavedMsg(`Saved declaration set v${res.version} (form factor: ${res.form_factor}).`);
    } catch (err: unknown) {
      setError(
        err instanceof ApiProblemError ? `${err.code}: ${err.message}` : "Failed to save context.",
      );
    }
  }

  async function handleStartScan(buildId: string) {
    setError(null);
    try {
      const started = await apiFetch<{ scan_id: string | null }>(
        `/api/v1/builds/${buildId}/scans?org_id=${orgId}`,
        {
          method: "POST",
          body: JSON.stringify({ declaration_set_id: declId }),
        },
      );
      if (started.scan_id) {
        setSelectedScanId(started.scan_id);
      }
      await loadAll();
    } catch (err: unknown) {
      setError(
        err instanceof ApiProblemError ? `${err.code}: ${err.message}` : "Scan start failed.",
      );
    }
  }

  async function handleExport(scanId: string, format: "JSON" | "HTML" | "PDF") {
    setError(null);
    try {
      const rep = await apiFetch<ReportOut>(`/api/v1/scans/${scanId}/reports?org_id=${orgId}`, {
        method: "POST",
        body: JSON.stringify({ format }),
      });
      setReportPreview(
        rep.content_preview ??
          `Generated ${rep.format} report (checksum ${rep.checksum.slice(0, 12)}…).`,
      );
    } catch (err: unknown) {
      setError(err instanceof ApiProblemError ? `${err.code}: ${err.message}` : "Export failed.");
    }
  }

  async function handleUpdateFindingStatus(e: FormEvent) {
    e.preventDefault();
    if (!selectedFinding) return;
    setError(null);
    setStatusSaving(true);
    try {
      const updated = await apiFetch<FindingOut>(
        `/api/v1/findings/${selectedFinding.id}/status?org_id=${orgId}`,
        {
          method: "PATCH",
          body: JSON.stringify({
            status: nextStatus,
            reason: statusReason.trim() || null,
          }),
        },
      );
      setSelectedFinding({ ...selectedFinding, current_status: updated.current_status });
      setStatusReason("");
      await loadAll();
    } catch (err: unknown) {
      setError(
        err instanceof ApiProblemError ? `${err.code}: ${err.message}` : "Status update failed.",
      );
    } finally {
      setStatusSaving(false);
    }
  }

  async function handleRequestAi(findingId: string) {
    setAiLoading(true);
    setAiResult(null);
    try {
      const res = await apiFetch<{
        status: string;
        reason?: string;
        curated_remediation: string[];
      }>(`/api/v1/findings/${findingId}/ai-explanation?org_id=${orgId}`, {
        method: "POST",
      });
      setAiResult(res);
    } catch (err: unknown) {
      setError(
        err instanceof ApiProblemError ? `${err.code}: ${err.message}` : "AI request failed.",
      );
    } finally {
      setAiLoading(false);
    }
  }

  async function handleCompare() {
    if (!baseScanId || !headScanId) return;
    setError(null);
    try {
      const cmp = await apiFetch<CompareOut>(
        `/api/v1/projects/${projectId}/compare?org_id=${orgId}&base=${baseScanId}&head=${headScanId}`,
      );
      setCompareResult(cmp);
    } catch (err: unknown) {
      setError(err instanceof ApiProblemError ? `${err.code}: ${err.message}` : "Compare failed.");
    }
  }

  if (loading) {
    return (
      <div className="rounded border border-[var(--border)] bg-[var(--surface)] p-6 text-sm">
        Loading project workspace...
      </div>
    );
  }

  if (error && !project) {
    return (
      <div
        role="alert"
        className="rounded border border-[var(--state-error)] bg-[var(--surface)] p-4 text-sm text-[var(--state-error)]"
      >
        {error}
      </div>
    );
  }

  if (!project) return null;

  const activeScan = scans.find((x) => x.id === selectedScanId) ?? scans[0];
  const criticalCount = findings.filter(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH",
  ).length;
  const warningCount = findings.filter(
    (f) => f.severity === "MEDIUM" || f.severity === "LOW",
  ).length;
  const passedCount = checks.filter((c) => c.result === "PASSED").length;
  const gapCount = checks.filter((c) => c.result === "NOT_ASSESSED" || c.result === "ERROR").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[var(--border)] pb-4">
        <div>
          <h1 className="text-2xl font-semibold">{project.name}</h1>
          <p className="text-sm text-[var(--text-muted)]">
            {project.platforms.join(" + ")} · {project.framework} · {project.category}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          className="rounded border border-[var(--border)] px-3 py-1.5 text-sm hover:border-[var(--accent)]"
        >
          Refresh status
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded border border-[var(--state-error)] bg-[var(--surface)] p-3 text-sm text-[var(--state-error)]"
        >
          {error}
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <section
          aria-label="Upload build"
          className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-4"
        >
          <h2 className="text-base font-semibold">1. Upload Build (.apk, .aab, .ipa)</h2>
          <p className="mt-1 text-xs text-[var(--text-muted)]">
            Uploads go directly to quarantine storage and are validated by an isolated worker.
            Maximum upload size is 220 MiB.
          </p>
          <input
            type="file"
            aria-label="Upload build artifact (.apk, .aab, .ipa)"
            accept=".apk,.aab,.ipa"
            onChange={(e) => void handleFileUpload(e)}
            className="mt-3 block text-sm"
          />
          {uploadMsg && <p className="mt-2 text-xs text-[var(--accent)]">{uploadMsg}</p>}
        </section>

        <section
          aria-label="Pre-scan context"
          className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-4"
        >
          <h2 className="text-base font-semibold">2. Pre-scan Context (Optional)</h2>
          <form onSubmit={handleSaveDeclarations} className="mt-2 flex flex-wrap items-end gap-3">
            <div>
              <label htmlFor="form-factor" className="block text-xs font-medium">
                Target form factor
              </label>
              <select
                id="form-factor"
                value={formFactor}
                onChange={(e) => setFormFactor(e.target.value)}
                className="mt-1 rounded border border-[var(--border)] bg-[var(--bg)] px-2 py-1 text-xs"
              >
                <option value="PHONE_TABLET">Phone / Tablet (API 36)</option>
                <option value="WEAR_OS">Wear OS (API 35)</option>
                <option value="AUTOMOTIVE">Automotive (API 35)</option>
                <option value="TV">TV (API 34)</option>
                <option value="XR">XR (API 34)</option>
              </select>
            </div>
            <div className="flex-1">
              <label htmlFor="privacy-url" className="block text-xs font-medium">
                Privacy Policy URL
              </label>
              <input
                id="privacy-url"
                type="url"
                placeholder="https://example.com/privacy"
                value={privacyUrl}
                onChange={(e) => setPrivacyUrl(e.target.value)}
                className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-2 py-1 text-xs"
              />
            </div>
            <button
              type="submit"
              className="rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1 text-xs font-medium hover:border-[var(--accent)]"
            >
              Save context
            </button>
          </form>
          {declSavedMsg && (
            <p className="mt-2 text-xs text-[var(--state-passed)]">{declSavedMsg}</p>
          )}
        </section>
      </div>

      <section aria-label="Builds" className="space-y-2">
        <h2 className="text-lg font-semibold">Builds ({builds.length})</h2>
        {builds.length === 0 ? (
          <p className="rounded border border-[var(--border)] bg-[var(--surface)] p-4 text-sm text-[var(--text-muted)]">
            No builds uploaded yet.
          </p>
        ) : (
          <ul className="space-y-2">
            {builds.map((b) => (
              <li
                key={b.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-[var(--border)] bg-[var(--surface)] p-3 text-sm"
              >
                <span className="font-mono">
                  {b.platform} · {b.artifact_type} · {b.sha256.slice(0, 12)}… ·{" "}
                  <strong>{b.status}</strong>
                  {b.intake_error_code && ` (${b.intake_error_code})`}
                </span>
                {b.status === "READY" && (
                  <button
                    type="button"
                    onClick={() => void handleStartScan(b.id)}
                    className="rounded bg-[var(--accent)] px-3 py-1 text-xs font-medium text-white"
                  >
                    Start scan
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      {activeScan && (
        <section
          aria-label="Scan assessment"
          className="space-y-4 rounded-md border border-[var(--border)] bg-[var(--surface)] p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <h2 className="text-lg font-semibold">
                Scan: <span className="font-mono">{activeScan.status}</span>
                {activeScan.status === "QUEUED" && activeScan.canary_snapshot?.queue_note && (
                  <span className="ml-2 rounded bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-900">
                    {activeScan.canary_snapshot.queue_note}
                  </span>
                )}
              </h2>
              {scans.length > 1 && (
                <select
                  aria-label="Select scan"
                  value={activeScan.id}
                  onChange={(e) => setSelectedScanId(e.target.value)}
                  className="rounded border border-[var(--border)] bg-[var(--bg)] px-2 py-1 font-mono text-xs"
                >
                  {scans.map((s, idx) => (
                    <option key={s.id} value={s.id}>
                      #{scans.length - idx} · {s.status} ({s.id.slice(0, 8)})
                    </option>
                  ))}
                </select>
              )}
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => void handleExport(activeScan.id, "JSON")}
                className="rounded border border-[var(--border)] px-3 py-1 text-xs hover:border-[var(--accent)]"
              >
                Export JSON
              </button>
              <button
                type="button"
                onClick={() => void handleExport(activeScan.id, "HTML")}
                className="rounded border border-[var(--border)] px-3 py-1 text-xs hover:border-[var(--accent)]"
              >
                Export HTML
              </button>
              <button
                type="button"
                onClick={() => void handleExport(activeScan.id, "PDF")}
                className="rounded border border-[var(--border)] px-3 py-1 text-xs hover:border-[var(--accent)]"
              >
                Export PDF
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3 text-center text-sm sm:grid-cols-4">
            <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-3">
              <div className="text-xl font-bold text-[var(--sev-critical)]">{criticalCount}</div>
              <div className="text-xs text-[var(--text-muted)]">Critical / High</div>
            </div>
            <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-3">
              <div className="text-xl font-bold text-[var(--sev-medium)]">{warningCount}</div>
              <div className="text-xs text-[var(--text-muted)]">Warnings</div>
            </div>
            <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-3">
              <div className="text-xl font-bold text-[var(--state-passed)]">{passedCount}</div>
              <div className="text-xs text-[var(--text-muted)]">Passed checks</div>
            </div>
            <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-3">
              <div className="text-xl font-bold text-[var(--state-notassessed)]">{gapCount}</div>
              <div className="text-xs text-[var(--text-muted)]">Not assessed / Error</div>
            </div>
          </div>

          <div className="flex gap-2 border-b border-[var(--border)] pb-2 text-sm" role="tablist">
            {(
              [
                ["findings", `Findings (${findings.length})`],
                ["coverage", `Coverage (${checks.length})`],
                ["compare", "Compare builds"],
                ["declarations", "Context"],
              ] as const
            ).map(([tabId, label]) => (
              <button
                key={tabId}
                type="button"
                role="tab"
                aria-selected={activeTab === tabId}
                onClick={() => setActiveTab(tabId)}
                className={`rounded px-3 py-1 text-xs font-medium ${
                  activeTab === tabId
                    ? "bg-[var(--accent)] text-white"
                    : "border border-[var(--border)] bg-[var(--bg)]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {activeTab === "findings" && (
            <div className="grid gap-4 lg:grid-cols-3">
              <div className="overflow-x-auto rounded border border-[var(--border)] bg-[var(--bg)] lg:col-span-2">
                {findings.length === 0 ? (
                  <p className="p-4 text-sm text-[var(--text-muted)]">
                    No findings recorded for this project.
                  </p>
                ) : (
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-[var(--border)] bg-[var(--surface)]">
                      <tr>
                        <th className="px-3 py-2">Severity</th>
                        <th className="px-3 py-2">Confidence</th>
                        <th className="px-3 py-2">Rule</th>
                        <th className="px-3 py-2">Summary</th>
                        <th className="px-3 py-2">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {findings.map((f) => (
                        <tr
                          key={f.id}
                          onClick={() => {
                            setSelectedFinding(f);
                            setNextStatus(f.current_status);
                          }}
                          className="cursor-pointer border-b border-[var(--border)] hover:bg-[var(--surface)]"
                        >
                          <td className="px-3 py-2">
                            {f.severity ? <SeverityBadge severity={f.severity as Severity} /> : "—"}
                          </td>
                          <td className="px-3 py-2">
                            <ConfidenceBadge confidence={f.confidence ?? "—"} />
                          </td>
                          <td className="px-3 py-2 font-mono">{f.rule_id}</td>
                          <td className="px-3 py-2">{f.summary ?? "—"}</td>
                          <td className="px-3 py-2 font-mono">{f.current_status}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>

              <aside
                aria-label="Finding detail"
                className="rounded border border-[var(--border)] bg-[var(--bg)] p-3 text-xs"
              >
                {!selectedFinding ? (
                  <p className="text-[var(--text-muted)]">
                    Select a finding row to inspect details and update its triage status.
                  </p>
                ) : (
                  <div className="space-y-3">
                    <div className="font-mono font-semibold">{selectedFinding.rule_id}</div>
                    <p>{selectedFinding.summary ?? "No summary recorded."}</p>
                    <form onSubmit={handleUpdateFindingStatus} className="space-y-2 pt-2">
                      <label htmlFor="finding-status" className="block font-medium">
                        Update Status
                      </label>
                      <select
                        id="finding-status"
                        value={nextStatus}
                        onChange={(e) => setNextStatus(e.target.value)}
                        className="w-full rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-1"
                      >
                        <option value="OPEN">OPEN</option>
                        <option value="NEEDS_REVIEW">NEEDS_REVIEW</option>
                        <option value="FIXED">FIXED</option>
                        <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
                        <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                      </select>
                      <input
                        type="text"
                        placeholder="Reason (required for Accepted Risk / False Positive)"
                        value={statusReason}
                        onChange={(e) => setStatusReason(e.target.value)}
                        className="w-full rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-1"
                      />
                      <button
                        type="submit"
                        disabled={statusSaving}
                        className="w-full rounded bg-[var(--accent)] px-3 py-1 font-medium text-white disabled:opacity-50"
                      >
                        {statusSaving ? "Saving..." : "Save status"}
                      </button>
                    </form>
                    <div className="border-t border-[var(--border)] pt-2">
                      <button
                        type="button"
                        disabled={aiLoading}
                        onClick={() => void handleRequestAi(selectedFinding.id)}
                        className="w-full rounded border border-[var(--border)] px-3 py-1 font-medium hover:border-[var(--accent)] disabled:opacity-50"
                      >
                        {aiLoading ? "Requesting AI..." : "Request AI explanation"}
                      </button>
                      {aiResult && (
                        <div className="mt-2 space-y-1 rounded border border-[var(--border)] bg-[var(--surface)] p-2">
                          <div className="font-semibold">
                            {aiResult.status === "AVAILABLE"
                              ? "AI-generated explanation"
                              : "AI explanation unavailable"}
                          </div>
                          {aiResult.reason && (
                            <p className="text-[var(--text-muted)]">{aiResult.reason}</p>
                          )}
                          <ul className="list-disc pl-4">
                            {aiResult.curated_remediation.map((s, i) => (
                              <li key={i}>{s}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </aside>
            </div>
          )}

          {activeTab === "coverage" && (
            <div className="overflow-x-auto rounded border border-[var(--border)] bg-[var(--bg)]">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border)] bg-[var(--surface)]">
                  <tr>
                    <th className="px-3 py-2">Rule</th>
                    <th className="px-3 py-2">Result</th>
                    <th className="px-3 py-2">Reason / Condition</th>
                  </tr>
                </thead>
                <tbody>
                  {checks.map((c) => (
                    <tr key={c.id} className="border-b border-[var(--border)]">
                      <td className="px-3 py-2 font-mono">{c.rule_id}</td>
                      <td className="px-3 py-2">
                        <CheckResultChip result={c.result} />
                      </td>
                      <td className="px-3 py-2 font-mono text-[var(--text-muted)]">
                        {c.reason_code ?? c.error_code ?? c.applicable_condition ?? "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {activeTab === "compare" && (
            <div className="space-y-3 rounded border border-[var(--border)] bg-[var(--bg)] p-3 text-xs">
              {scans.length < 2 ? (
                <p className="text-[var(--text-muted)]">
                  Run at least two scans to compare findings across builds.
                </p>
              ) : (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label="Base scan"
                      value={baseScanId}
                      onChange={(e) => setBaseScanId(e.target.value)}
                      className="rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-1 font-mono"
                    >
                      {scans.map((s) => (
                        <option key={s.id} value={s.id}>
                          Base: {s.id.slice(0, 8)} ({s.status})
                        </option>
                      ))}
                    </select>
                    <select
                      aria-label="Head scan"
                      value={headScanId}
                      onChange={(e) => setHeadScanId(e.target.value)}
                      className="rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-1 font-mono"
                    >
                      {scans.map((s) => (
                        <option key={s.id} value={s.id}>
                          Head: {s.id.slice(0, 8)} ({s.status})
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => void handleCompare()}
                      className="rounded bg-[var(--accent)] px-3 py-1 font-medium text-white"
                    >
                      Compare
                    </button>
                  </div>
                  {compareResult && (
                    <div className="grid grid-cols-4 gap-2 text-center">
                      <div className="rounded border border-[var(--border)] p-2">
                        <div className="font-bold">{compareResult.new_count}</div>
                        <div className="text-[var(--text-muted)]">New</div>
                      </div>
                      <div className="rounded border border-[var(--border)] p-2">
                        <div className="font-bold">{compareResult.resolved_count}</div>
                        <div className="text-[var(--text-muted)]">Resolved</div>
                      </div>
                      <div className="rounded border border-[var(--border)] p-2">
                        <div className="font-bold">{compareResult.persistent_count}</div>
                        <div className="text-[var(--text-muted)]">Persistent</div>
                      </div>
                      <div className="rounded border border-[var(--border)] p-2">
                        <div className="font-bold">{compareResult.changed_severity_count}</div>
                        <div className="text-[var(--text-muted)]">Severity changed</div>
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {activeTab === "declarations" && (
            <div className="rounded border border-[var(--border)] bg-[var(--bg)] p-3 text-xs text-[var(--text-muted)]">
              Current form factor: <strong className="text-[var(--text)]">{formFactor}</strong> ·
              Privacy URL:{" "}
              <strong className="text-[var(--text)]">{privacyUrl || "Not provided"}</strong>
            </div>
          )}

          {reportPreview && (
            <pre className="max-h-64 overflow-auto rounded border border-[var(--border)] bg-[var(--bg)] p-3 text-xs">
              {reportPreview}
            </pre>
          )}
        </section>
      )}

      <LimitationsCallout />
    </div>
  );
}
