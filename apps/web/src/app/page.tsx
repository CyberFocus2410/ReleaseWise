"use client";

import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";
import { LimitationsCallout } from "@/components/Badges";
import {
  apiFetch,
  ApiProblemError,
  hasActiveSession,
  type MeResponse,
  type ProjectOut,
  type ProjectListResponse,
} from "@/lib/api-client";

export default function ProjectsHomePage() {
  const [me, setMe] = useState<MeResponse | null>(null);
  const [projects, setProjects] = useState<ProjectOut[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [androidSelected, setAndroidSelected] = useState(true);
  const [iosSelected, setIosSelected] = useState(false);
  const [framework, setFramework] = useState<"NATIVE" | "FLUTTER" | "REACT_NATIVE" | "OTHER">(
    "NATIVE",
  );
  const [category, setCategory] = useState("Productivity");
  const [submitting, setSubmitting] = useState(false);

  async function loadWorkspace() {
    setLoading(true);
    setError(null);
    if (!hasActiveSession()) {
      setLoading(false);
      return;
    }
    try {
      const profile = await apiFetch<MeResponse>("/api/v1/me");
      setMe(profile);
      const firstOrg = profile.organizations[0];
      if (firstOrg) {
        const list = await apiFetch<ProjectListResponse>(
          `/api/v1/orgs/${firstOrg.org_id}/projects`,
        );
        setProjects(list.items);
      }
    } catch (err: unknown) {
      setError(
        err instanceof ApiProblemError
          ? `${err.code}: ${err.message}`
          : "Unable to load workspace from API.",
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadWorkspace();
  }, []);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    const firstOrg = me?.organizations[0];
    if (!firstOrg) return;
    const platforms: Array<"ANDROID" | "IOS"> = [];
    if (androidSelected) platforms.push("ANDROID");
    if (iosSelected) platforms.push("IOS");
    if (platforms.length === 0) {
      setError("project.platform_required: Select at least one platform.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      await apiFetch<ProjectOut>(`/api/v1/orgs/${firstOrg.org_id}/projects`, {
        method: "POST",
        body: JSON.stringify({ name, platforms, framework, category }),
      });
      setName("");
      await loadWorkspace();
    } catch (err: unknown) {
      setError(
        err instanceof ApiProblemError
          ? `${err.code}: ${err.message}`
          : "Failed to create project.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold">Projects</h1>
          <p className="text-sm text-[var(--text-muted)]">
            Independent Android and iOS pre-release readiness workspace.
          </p>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-md border border-[var(--state-error)] bg-[var(--surface)] p-3 text-sm text-[var(--state-error)]"
        >
          {error}
        </div>
      )}

      {loading ? (
        <div className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-6 text-sm text-[var(--text-muted)]">
          Loading workspace...
        </div>
      ) : !me ? (
        <div className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-6">
          <h2 className="text-lg font-medium">Sign in required</h2>
          <p className="mt-1 text-sm text-[var(--text-muted)]">
            Authenticate with your OIDC bearer token to view or create projects.
          </p>
          <Link
            href="/signin"
            className="mt-4 inline-block rounded bg-[var(--accent)] px-4 py-2 text-sm font-medium text-white"
          >
            Go to Sign in
          </Link>
        </div>
      ) : (
        <div className="grid gap-6 lg:grid-cols-3">
          <section className="space-y-3 lg:col-span-2" aria-label="Project list">
            {projects.length === 0 ? (
              <div className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-6 text-sm text-[var(--text-muted)]">
                No projects yet. Create your first project to upload an APK, AAB, or IPA build.
              </div>
            ) : (
              projects.map((p) => (
                <Link
                  key={p.id}
                  href={`/projects/${p.id}?org_id=${p.org_id}`}
                  className="block rounded-md border border-[var(--border)] bg-[var(--surface)] p-4 hover:border-[var(--accent)]"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold">{p.name}</span>
                    <span className="font-mono text-xs text-[var(--text-muted)]">
                      {p.platforms.join(" + ")} · {p.framework}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-[var(--text-muted)]">{p.category}</p>
                </Link>
              ))
            )}
          </section>

          <section
            aria-label="Create project"
            className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-4"
          >
            <h2 className="text-base font-semibold">New Project</h2>
            <form onSubmit={handleCreate} className="mt-3 space-y-3 text-sm">
              <div>
                <label htmlFor="proj-name" className="block font-medium">
                  Project name
                </label>
                <input
                  id="proj-name"
                  required
                  maxLength={80}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
                />
              </div>
              <fieldset>
                <legend className="font-medium">Platforms</legend>
                <div className="mt-1 flex gap-4">
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={androidSelected}
                      onChange={(e) => setAndroidSelected(e.target.checked)}
                    />
                    Android
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={iosSelected}
                      onChange={(e) => setIosSelected(e.target.checked)}
                    />
                    iOS
                  </label>
                </div>
              </fieldset>
              <div>
                <label htmlFor="proj-fw" className="block font-medium">
                  Framework
                </label>
                <select
                  id="proj-fw"
                  value={framework}
                  onChange={(e) =>
                    setFramework(e.target.value as "NATIVE" | "FLUTTER" | "REACT_NATIVE" | "OTHER")
                  }
                  className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
                >
                  <option value="NATIVE">Native</option>
                  <option value="FLUTTER">Flutter</option>
                  <option value="REACT_NATIVE">React Native</option>
                  <option value="OTHER">Other</option>
                </select>
              </div>
              <div>
                <label htmlFor="proj-cat" className="block font-medium">
                  Category
                </label>
                <input
                  id="proj-cat"
                  required
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
                />
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="w-full rounded bg-[var(--accent)] px-4 py-2 font-medium text-white disabled:opacity-50"
              >
                {submitting ? "Creating..." : "Create project"}
              </button>
            </form>
          </section>
        </div>
      )}

      <LimitationsCallout />
    </div>
  );
}
