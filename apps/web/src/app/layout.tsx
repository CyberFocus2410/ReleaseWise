import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { StatusBanner } from "@/components/StatusBanner";
import "./globals.css";

export const metadata: Metadata = {
  title: "AppReady AI — Pre-Release Readiness Assessment",
  description:
    "Independent Android and iOS pre-release readiness platform with evidence-backed findings.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-[var(--accent)] focus:px-3 focus:py-2 focus:text-white"
        >
          Skip to main content
        </a>
        <StatusBanner />
        <header className="border-b border-[var(--border)] bg-[var(--surface)]">
          <div className="mx-auto flex max-w-[1200px] items-center justify-between px-4 py-3">
            <Link href="/" className="text-base font-semibold text-[var(--text)]">
              AppReady AI
            </Link>
            <nav aria-label="Primary navigation" className="flex items-center gap-5 text-sm">
              <Link href="/" className="hover:text-[var(--accent)]">
                Projects
              </Link>
              <Link href="/rules" className="hover:text-[var(--accent)]">
                Rules
              </Link>
              <Link href="/status" className="hover:text-[var(--accent)]">
                Status
              </Link>
              <Link href="/settings" className="hover:text-[var(--accent)]">
                Organisation
              </Link>
              <Link
                href="/signin"
                className="rounded border border-[var(--border)] px-3 py-1 hover:border-[var(--accent)]"
              >
                Sign in
              </Link>
            </nav>
          </div>
        </header>
        <main id="main-content" className="mx-auto max-w-[1200px] px-4 py-6">
          {children}
        </main>
      </body>
    </html>
  );
}
