# AppReady AI (ReleaseWise)

Independent Android & iOS pre-release readiness platform that audits mobile app builds (`.apk`, `.aab`, `.ipa`) before store submission.

> **Important:** AppReady is an independent pre-release assessment. It is not affiliated with or endorsed by Google or Apple, is not an official store review, and cannot guarantee approval or detect every rejection reason.

## Core Project Idea

Mobile teams routinely lose days to avoidable Google Play and App Store rejections—misconfigured `targetSdk` or 16 KB ELF page alignment, accidentally exported components or debuggable flags, missing iOS `PrivacyInfo.xcprivacy` required-reason declarations, mismatched data-safety disclosures, or insecure transport/entitlements.

**ReleaseWise (AppReady AI)** shifts those checks left into a deterministic, evidence-backed pre-release pipeline:
1. **Quarantine & Malware Intake:** Uploads go via presigned S3 URLs into a quarantine bucket, are streamed through ClamAV (`INSTREAM`) with fail-closed readiness, and are validated against strict archive/decompression limits.
2. **Ephemeral No-Egress Sandbox:** Artifact parsing (AXML, `Info.plist`, Mach-O, ELF, ZIP/AAB) runs inside an isolated, network-blocked sandbox container (`internal: true`, per-request subprocess `RLIMIT` caps, token-authenticated API) so hostile or malformed binaries cannot compromise the worker or exfiltrate data.
3. **Deterministic Rule Engine & Signed Rulepacks:** Evaluates versioned, Ed25519-signed policy packs (`packages/rulepack/`) against extracted binary evidence and the project's Data Safety / Privacy Declaration wizard, producing `PASSED`, `FAILED`, `NOT_ASSESSED`, or `NOT_APPLICABLE` outcomes with zero silent fallbacks.
4. **Evidence, Comparison & Auditability:** Every finding links to exact extracted evidence, supports scan-to-scan diffing, exports JSON/HTML/PDF reports with mandatory limitations notices, and enforces multi-tenant PostgreSQL Row-Level Security (RLS) plus append-only audit logs.

## Repository Layout

- `docs/` — Canonical specifications (`PRD.md`, `FRD.md`, `Design.md`, `architecture.md`, `rules.md`, `memory.md`, `decision.md`, `runbook.md`, `runbook-drills.md`)
- `apps/web/` — Next.js + TypeScript + Tailwind frontend
- `services/api/` — FastAPI + Pydantic v2 + Alembic
- `services/worker/` — Sandboxed intake and scan workers
- `packages/rulepack/` — Signed rule pack YAML, builder, and verifier
- `packages/rule-engine/` — Pure evaluators and total-function executor
- `packages/contracts/` — OpenAPI specification and generated TypeScript client
- `fixtures/` — Canary and rule fixtures with build recipes and SHA-256 hashes
- `infra/` — Docker/K8s manifests, NetworkPolicies, sandbox config
- `tests/` — Unit, zero-fallback, contract, integration, security, chaos, E2E suites
- `tools/` — Guardrail scripts (`scan_forbidden.py`, `copy_linter.py`)

## Quickstart & Quality Gate

```powershell
# Start infrastructure stack (Postgres, SeaweedFS, ClamAV, sandbox_probe, worker)
docker compose -f infra/docker-compose.yml up -d

# Fast local gate (parallel static checks, zero-fallback, unit, rule fixtures, security)
.\.venv\Scripts\python.exe tools/gate.py --quick

# Full release gate (adds corpus diff, 60s sandbox fuzz, integration, Trivy, Cosign, Docker E2E, chaos, audits, SBOM)
.\.venv\Scripts\python.exe tools/gate.py --full
```

## Not verified / not production-ready

The following items have **not** been executed or cleared for production:
- **GitHub Actions run:** `.github/workflows/ci.yml` is committed and pushed to `CyberFocus2410/ReleaseWise`, awaiting its first hosted GitHub Actions runner execution.
- **Production OIDC:** Verified only against the local dev OIDC server (`tools/dev_oidc.py`) and RSA test fixtures; no real managed OIDC provider (Auth0/Okta/Google/Entra) has been wired or tested.
- **Deployed environment:** No cloud/Kubernetes staging or production deployment has been provisioned or smoke-tested.
- **Load test:** No concurrent upload/scan throughput or soak load test has been run.
- **Penetration test:** No external third-party penetration test has been performed (automated `gitleaks` + OWASP ZAP baseline only).
- **Real Xcode-built iOS IPAs (`NOT RUN`):** No macOS/Xcode toolchain available; `RULE-IOS-001..013` have not been run on a real Xcode-built IPA (`fixtures/corpus/README.md` documents the human export procedure and automatic test `tests/corpus/test_real_ipa_corpus.py`).
- **Real FOSS Android AABs (`PARTIAL`):** `./gradlew bundleRelease` on `OneList`, `counting`, and `a1tox` failed (`OneList` produced no `-release.aab` within 240s; `counting`/`a1tox` clone failed); built and sandbox-verified a real `bundletool build-bundle` AAB (`onelist-bundletool.aab`, `1,559,547` bytes) from `aapt2 link --proto-format` + corpus DEX.
- **Commercial ad/analytics SDKs (`GAP`):** 0 proprietary/commercial ad SDKs in corpus because F-Droid's FOSS inclusion policy excludes proprietary ad binaries; corpus includes 5 open-source crash/analytics SDK APKs (`org/acra`, `io/sentry`, `ly/count/android`).
- **Quality gate & supply chain:** `python tools/gate.py --quick` (parallel static/lint/types, unit, rule fixtures, zero-fallback, fuzz replay, security) and `python tools/gate.py --full` (adds corpus diff, 60s sandbox fuzz smoke, integration, Trivy `CRITICAL,HIGH --ignore-unfixed`, Cosign sign/verify, containerized Playwright E2E against `appready-api:prod` + `appready-web:e2e`, chaos, `npm audit`, `pip-audit`, SBOM). `.github/workflows/ci.yml` uses keyless GitHub OIDC Cosign (`id-token: write`) and a monthly (`0 3 1 * *`) `--no-cache --pull` base-image rebuild + Trivy report job; operational procedures and drill checklists are in `docs/runbook.md` and `docs/runbook-drills.md`.
- **Alerting & retries:** `AlertDispatcher` persists dedup/retry state in PostgreSQL (`alert_states`), delivers via webhook + SMTP, and emits periodic `"alerting alive"` heartbeats; worker capacity retries (`429 RESOURCE_LIMIT`, cap `6` with jitter + `"Queued: high load"` UI badge) are tracked separately from failure retries (cap `2`).
- **Upload / parse size cap (`DEC-027`):** Reconciled from provisional `1 GiB` to `220 MiB` (`docs/FRD.md` `FR-UPL-005`) matching `sandbox_probe` streaming + `2560m` tmpfs / `3584m` RAM / `MAX_CONCURRENT=3` limits.
- **Legal sign-offs (`needs-human`):**
  - **ClamAV GPL-2.0** sidecar isolation boundary (`DEC-026`)
  - **MobSF** GPL-3.0 position (`DEC-009`)
  - Pending `[VERIFY]` policy rules (`RULE-IOS-009`, `RULE-AND-002`, `RULE-IOS-004`, `RULE-AND-008`, `RULE-AND-014`, `RULE-XPL-001..003`, `005..008`)
- **Blocked:** Marketing site (`FT-6`, `appready-site.html` absent from workspace).
