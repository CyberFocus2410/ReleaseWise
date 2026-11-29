import type { components } from "@/generated/api";

export type MeResponse = components["schemas"]["MeResponse"];
export type ProjectOut = components["schemas"]["ProjectOut"];
export type ProjectCreateRequest = components["schemas"]["ProjectCreateRequest"];
export type ProjectListResponse = components["schemas"]["ProjectListResponse"];
export type BuildListResponse = components["schemas"]["BuildListResponse"];
export type ReadinessStatusResponse = components["schemas"]["ReadinessStatusResponse"];
export type RuleMetadataOut = components["schemas"]["RuleMetadataOut"];
export type FindingOut = components["schemas"]["FindingOut"];
export type OrgSettingsOut = components["schemas"]["OrgSettingsOut"];
export type CompareOut = components["schemas"]["CompareOut"];

export class ApiProblemError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, detail: string) {
    super(detail);
    this.status = status;
    this.code = code;
  }
}

export function getApiBaseUrl(): string {
  return process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://127.0.0.1:8000";
}

function getCookieValue(name: string): string | null {
  if (typeof document === "undefined") return null;
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

export function hasActiveSession(): boolean {
  return Boolean(getCookieValue("appready_csrf"));
}

export async function establishCookieSession(bearerToken: string): Promise<void> {
  const res = await fetch(`${getApiBaseUrl()}/api/v1/auth/session`, {
    method: "POST",
    credentials: "include",
    headers: { Authorization: `Bearer ${bearerToken}` },
  });
  if (!res.ok) {
    throw new ApiProblemError(res.status, `http.${res.status}`, "Session creation failed");
  }
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("Content-Type", "application/json");
  const csrf = getCookieValue("appready_csrf");
  if (csrf) {
    headers.set("X-CSRF-Token", csrf);
  }

  const res = await fetch(`${getApiBaseUrl()}${path}`, {
    ...init,
    headers,
    credentials: "include",
    cache: "no-store",
  });

  if (!res.ok) {
    let code = `http.${res.status}`;
    let detail = res.statusText || "Request failed";
    try {
      const body = (await res.json()) as { code?: string; detail?: string };
      if (body.code) code = body.code;
      if (body.detail) detail = body.detail;
    } catch {
      // Non-JSON error body
    }
    throw new ApiProblemError(res.status, code, detail);
  }

  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}
