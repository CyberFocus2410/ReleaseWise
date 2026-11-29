"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { apiFetch, ApiProblemError, establishCookieSession } from "@/lib/api-client";

export default function SignInPage() {
  const router = useRouter();
  const [token, setToken] = useState("");
  const [email, setEmail] = useState("dev@appready.local");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function verifyAndRedirect(tok: string) {
    try {
      await establishCookieSession(tok);
      await apiFetch("/api/v1/me");
      router.push("/");
    } catch (err: unknown) {
      setError(
        err instanceof ApiProblemError ? `${err.code}: ${err.message}` : "Authentication failed."
      );
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await verifyAndRedirect(token.trim());
    } finally {
      setLoading(false);
    }
  }

  async function handleDevOidc() {
    setError(null);
    setLoading(true);
    try {
      const devOidcUrl = process.env.NEXT_PUBLIC_DEV_OIDC_URL ?? "http://127.0.0.1:9090";
      const resp = await fetch(`${devOidcUrl}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, subject: `dev-${email}` })
      });
      if (!resp.ok) {
        throw new Error(`OIDC endpoint returned ${resp.status}`);
      }
      const data = (await resp.json()) as { access_token: string };
      await verifyAndRedirect(data.access_token);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Sign-in failed.");
    } finally {
      setLoading(false);
    }
  }

  if (process.env.NEXT_PUBLIC_ENABLE_DEV_AUTH !== "true") {
    return (
      <div className="mx-auto max-w-md space-y-6">
        <div>
          <h1 className="text-2xl font-semibold">Sign in</h1>
          <p className="text-sm text-[var(--text-muted)]">
            Authenticate via your configured OIDC identity provider.
          </p>
        </div>
        <div className="rounded-md border border-[var(--border)] bg-[var(--surface)] p-4 text-sm text-[var(--text-muted)]">
          Production OIDC sign-in must be configured via your OIDC provider (DEC-018).
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-md space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">Sign in</h1>
        <p className="text-sm text-[var(--text-muted)]">
          Authenticate via your configured OIDC identity provider.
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

      <section className="space-y-3 rounded-md border border-[var(--border)] bg-[var(--surface)] p-4">
        <h2 className="text-base font-semibold">Local Dev OIDC Sign-in</h2>
        <div>
          <label htmlFor="dev-email" className="block text-sm font-medium">
            Email
          </label>
          <input
            id="dev-email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5 text-sm"
          />
        </div>
        <button
          type="button"
          disabled={loading}
          onClick={() => void handleDevOidc()}
          className="w-full rounded bg-[var(--accent)] px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
        >
          {loading ? "Signing in..." : "Sign in with Dev OIDC"}
        </button>
      </section>

      <form
        onSubmit={handleSubmit}
        className="space-y-3 rounded-md border border-[var(--border)] bg-[var(--surface)] p-4"
      >
        <h2 className="text-base font-semibold">Or Paste OIDC Bearer Token</h2>
        <div>
          <label htmlFor="oidc-token" className="block text-sm font-medium">
            Bearer Token
          </label>
          <textarea
            id="oidc-token"
            required
            rows={3}
            value={token}
            onChange={(e) => setToken(e.target.value)}
            className="mt-1 w-full rounded border border-[var(--border)] bg-[var(--bg)] p-2 font-mono text-xs"
          />
        </div>
        <button
          type="submit"
          disabled={loading}
          className="w-full rounded border border-[var(--border)] px-4 py-2 text-sm font-medium hover:border-[var(--accent)] disabled:opacity-50"
        >
          Verify Token
        </button>
      </form>
    </div>
  );
}
