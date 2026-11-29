"use client";

import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { apiFetch, ApiProblemError } from "@/lib/api-client";

const PLACEHOLDER_RE = /\b(lorem|todo|test|sample)\b/i;

interface DeclarationVersion {
  id: string;
  project_id: string;
  version: number;
  privacy_policy_url: string | null;
  form_factor: string;
  created_at: string;
}

export default function DeclarationsWizardPage() {
  const params = useParams<{ id: string }>();
  const searchParams = useSearchParams();
  const orgId = searchParams.get("org_id") ?? "";
  const projectId = params.id;

  const [formFactor, setFormFactor] = useState("PHONE_TABLET");
  const [privacyUrl, setPrivacyUrl] = useState("");
  const [collectsData, setCollectsData] = useState("no");
  const [sharesData, setSharesData] = useState("no");
  const [hasAds, setHasAds] = useState("no");
  const [hasLogin, setHasLogin] = useState("no");
  const [accountDeletion, setAccountDeletion] = useState("n/a");
  const [listingTitle, setListingTitle] = useState("");
  const [listingShortDesc, setListingShortDesc] = useState("");
  const [versions, setVersions] = useState<DeclarationVersion[]>([]);
  const [dirty, setDirty] = useState(false);
  const [autosaving, setAutosaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const loadedRef = useRef(false);

  const notAssessedCount = useMemo(() => {
    let n = 0;
    if (!privacyUrl.trim()) n += 2; // Privacy policy presence & HTTPS checks
    if (collectsData === "no" && sharesData === "no") n += 1; // Data-safety correlation
    if (hasLogin === "yes" && accountDeletion === "n/a") n += 1; // Account deletion check
    if (!listingTitle.trim() || !listingShortDesc.trim()) n += 1; // Store listing metadata
    return n;
  }, [privacyUrl, collectsData, sharesData, hasLogin, accountDeletion, listingTitle, listingShortDesc]);

  const loadVersions = useCallback(async () => {
    if (!orgId) return;
    try {
      const list = await apiFetch<DeclarationVersion[]>(
        `/api/v1/projects/${projectId}/declarations?org_id=${orgId}`,
      );
      setVersions(list);
      const first = list[0];
      if (first && !loadedRef.current) {
        loadedRef.current = true;
        setFormFactor(first.form_factor);
        setPrivacyUrl(first.privacy_policy_url ?? "");
      }
    } catch {
      // Ignore initial load error if unauthenticated or no prior declarations
    }
  }, [orgId, projectId]);

  useEffect(() => {
    void loadVersions();
  }, [loadVersions]);

  const saveDeclarations = useCallback(
    async (isAuto: boolean) => {
      if (!orgId) return;
      if (PLACEHOLDER_RE.test(listingTitle) || PLACEHOLDER_RE.test(listingShortDesc)) {
        if (!isAuto) {
          setError("Listing fields contain placeholder text (todo/lorem/test/sample).");
        }
        return;
      }
      setError(null);
      if (isAuto) setAutosaving(true);
      try {
        const res = await apiFetch<DeclarationVersion>(
          `/api/v1/projects/${projectId}/declarations?org_id=${orgId}`,
          {
            method: "PUT",
            body: JSON.stringify({
              form_factor: formFactor,
              privacy_policy_url: privacyUrl.trim() || null,
              questionnaire: {
                collects_data: collectsData,
                shares_data: sharesData,
                has_ads: hasAds,
                has_login: hasLogin,
                account_deletion: accountDeletion,
              },
              listing: {
                title: listingTitle.trim(),
                short_description: listingShortDesc.trim(),
              },
            }),
          },
        );
        setVersions((prev) => [res, ...prev.filter((v) => v.version !== res.version)]);
        setDirty(false);
        setStatusMsg(
          isAuto
            ? `Autosaved declaration set v${res.version}.`
            : `Saved declaration set v${res.version}.`,
        );
      } catch (err: unknown) {
        if (!isAuto) {
          setError(err instanceof ApiProblemError ? `${err.code}: ${err.message}` : "Save failed.");
        }
      } finally {
        setAutosaving(false);
      }
    },
    [
      orgId,
      projectId,
      formFactor,
      privacyUrl,
      collectsData,
      sharesData,
      hasAds,
      hasLogin,
      accountDeletion,
      listingTitle,
      listingShortDesc,
    ],
  );

  useEffect(() => {
    if (!dirty) return;
    const timer = setTimeout(() => {
      void saveDeclarations(true);
    }, 800);
    return () => clearTimeout(timer);
  }, [dirty, saveDeclarations]);

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    await saveDeclarations(false);
  }

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold">Declarations & Store Listing</h1>
        <Link
          href={`/projects/${projectId}?org_id=${orgId}`}
          className="text-sm text-[var(--accent)] underline"
        >
          Back to project
        </Link>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded border border-[var(--state-error)] bg-[var(--surface)] p-3 text-sm text-[var(--state-error)]"
        >
          {error}
        </div>
      )}
      {statusMsg && (
        <div
          role="status"
          className="rounded border border-[var(--state-passed)] bg-[var(--surface)] p-3 text-sm text-[var(--state-passed)]"
        >
          {statusMsg}
        </div>
      )}

      <div
        data-testid="not-assessed-preview"
        className="rounded border border-[var(--border)] bg-[var(--surface)] px-4 py-2 text-sm text-[var(--fg-muted)]"
      >
        <strong className="text-[var(--fg)]">{notAssessedCount}</strong>{" "}
        {notAssessedCount === 1 ? "check" : "checks"} will be not assessed based on current answers.
        {autosaving && <span className="ml-2 text-xs text-[var(--accent)]">Autosaving…</span>}
      </div>

      <form
        onSubmit={handleSave}
        onChange={() => setDirty(true)}
        className="space-y-4 rounded-md border border-[var(--border)] bg-[var(--surface)] p-4 text-sm"
      >
        <div>
          <label htmlFor="wiz-ff" className="block font-medium">
            Target form factor
          </label>
          <select
            id="wiz-ff"
            value={formFactor}
            onChange={(e) => setFormFactor(e.target.value)}
            className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
          >
            <option value="PHONE_TABLET">Phone / Tablet</option>
            <option value="WEAR_OS">Wear OS</option>
            <option value="AUTOMOTIVE">Automotive</option>
            <option value="TV">TV</option>
            <option value="XR">XR</option>
          </select>
        </div>

        <div>
          <label htmlFor="wiz-priv" className="block font-medium">
            Privacy Policy URL (HTTPS)
          </label>
          <input
            id="wiz-priv"
            type="url"
            value={privacyUrl}
            onChange={(e) => setPrivacyUrl(e.target.value)}
            className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
          />
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label htmlFor="wiz-collects" className="block font-medium">
              Collects user data?
            </label>
            <select
              id="wiz-collects"
              value={collectsData}
              onChange={(e) => setCollectsData(e.target.value)}
              className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
            >
              <option value="no">No</option>
              <option value="yes">Yes</option>
            </select>
          </div>
          <div>
            <label htmlFor="wiz-shares" className="block font-medium">
              Shares data with third parties?
            </label>
            <select
              id="wiz-shares"
              value={sharesData}
              onChange={(e) => setSharesData(e.target.value)}
              className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
            >
              <option value="no">No</option>
              <option value="yes">Yes</option>
            </select>
          </div>
          <div>
            <label htmlFor="wiz-ads" className="block font-medium">
              Contains ads or ad SDKs?
            </label>
            <select
              id="wiz-ads"
              value={hasAds}
              onChange={(e) => setHasAds(e.target.value)}
              className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
            >
              <option value="no">No</option>
              <option value="yes">Yes</option>
            </select>
          </div>
          <div>
            <label htmlFor="wiz-login" className="block font-medium">
              Requires login?
            </label>
            <select
              id="wiz-login"
              value={hasLogin}
              onChange={(e) => setHasLogin(e.target.value)}
              className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
            >
              <option value="no">No</option>
              <option value="yes">Yes</option>
            </select>
          </div>
        </div>

        <div>
          <label htmlFor="wiz-del" className="block font-medium">
            In-app account deletion path
          </label>
          <select
            id="wiz-del"
            value={accountDeletion}
            onChange={(e) => setAccountDeletion(e.target.value)}
            className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
          >
            <option value="n/a">No account creation</option>
            <option value="confirmed">Confirmed in-app + web deletion URL</option>
            <option value="missing">Not yet implemented</option>
          </select>
        </div>

        <div>
          <label htmlFor="wiz-title" className="block font-medium">
            Store listing title (max 30 chars)
          </label>
          <input
            id="wiz-title"
            maxLength={30}
            value={listingTitle}
            onChange={(e) => setListingTitle(e.target.value)}
            className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
          />
        </div>

        <div>
          <label htmlFor="wiz-short" className="block font-medium">
            Short description (max 80 chars)
          </label>
          <input
            id="wiz-short"
            maxLength={80}
            value={listingShortDesc}
            onChange={(e) => setListingShortDesc(e.target.value)}
            className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5"
          />
        </div>

        <button
          type="submit"
          className="rounded bg-[var(--accent)] px-4 py-2 font-medium text-white"
        >
          Save declarations
        </button>
      </form>

      <section
        aria-label="Declaration version history"
        className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-4 text-sm"
      >
        <h2 className="mb-2 font-semibold">Version history</h2>
        {versions.length === 0 ? (
          <p className="text-[var(--fg-muted)]">No saved declaration versions yet.</p>
        ) : (
          <ul className="space-y-1">
            {versions.map((v) => (
              <li key={v.id} className="flex items-center justify-between border-b border-[var(--border)] py-1 last:border-b-0">
                <span>
                  v{v.version} · {v.form_factor}
                </span>
                <span className="text-xs text-[var(--fg-muted)]">
                  {new Date(v.created_at).toLocaleString()}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
