# AppReady AI — decision.md (Decision Log / ADRs)

Format per entry: **Status** · **Context** · **Decision** · **Consequences** · **Revisit when**.
Statuses: `ACCEPTED` (binding) · `PROVISIONAL` (proceed, validate) · `PROPOSED` (needs sign-off) · `OPEN` (undecided) · `SUPERSEDED`.
Rule: nobody changes an `ACCEPTED` decision by editing it. Add a new entry that supersedes it.
Date of all entries below: 2026-11-28 unless stated.

## Index

| ID | Title | Status |
|---|---|---|
| DEC-001 | Positioning: pre-release readiness, no approval claims | ACCEPTED |
| DEC-002 | Zero silent degradation (no fallback modes) | ACCEPTED |
| DEC-003 | Five-state Check Result model; no default pass | ACCEPTED |
| DEC-004 | Severity and confidence are separate | ACCEPTED |
| DEC-005 | Categorical summary; no score in MVP | ACCEPTED (revisit with evidence) |
| DEC-006 | Static-first MVP; dynamic analysis deferred | ACCEPTED |
| DEC-007 | Both platforms in MVP, with explicit capability matrix | ACCEPTED |
| DEC-008 | iOS input: IPA only in MVP | PROVISIONAL |
| DEC-009 | Scanner strategy and MobSF/GPL handling | PROVISIONAL (legal gate) |
| DEC-010 | Application stack | PROVISIONAL |
| DEC-011 | Postgres-backed job queue | PROVISIONAL |
| DEC-012 | Storage, encryption, key model | PROVISIONAL |
| DEC-013 | Sandbox technology | PROVISIONAL (spike) |
| DEC-014 | AI: explain only, structured input only | ACCEPTED |
| DEC-015 | Versioned, signed Rule Packs | ACCEPTED |
| DEC-016 | Hosting: cloud first, self-host later | PROVISIONAL |
| DEC-017 | Multi-tenancy: org_id + RLS from day one | ACCEPTED |
| DEC-018 | Authentication approach | PROPOSED |
| DEC-019 | Retention defaults | PROVISIONAL |
| DEC-020 | External lookups and telemetry are opt-in | ACCEPTED |
| DEC-021 | Canary-gated engines | ACCEPTED |
| DEC-022 | Pricing | OPEN |
| DEC-023 | Region / data residency | OPEN |
| DEC-024 | Product name / trademark | OPEN |
| DEC-025 | Document set and canonical sources | ACCEPTED |

---

### DEC-001 — Positioning: pre-release readiness, no approval claims
- **Context:** The brief is explicit: no guarantee, no rejection probability, not an official review.
- **Decision:** All product, marketing and UI copy describes AppReady as an independent pre-release assessment. A fixed limitations block ships in every report (FR-REP-005). Copy linter enforces banned phrases (rules.md B.8).
- **Consequences:** Less "magic" marketing, higher trust. Legal exposure reduced.
- **Revisit when:** Never for the guarantee claim. Wording may be refined.

### DEC-002 — Zero silent degradation (no fallback modes)
- **Context:** The product owner requires that nothing runs in a fallback mode and nothing is silently broken. Literal "never fails" is impossible; hiding failure is the real danger for a compliance tool.
- **Decision:** Correctness-critical components fail **closed** (scanning paused, banner shown). Non-critical components fail **visibly** ("unavailable"). No mock/stub/noop engines exist in production artifacts. Defaults never produce `PASSED`. Enforced by readiness gating, canaries, DB constraints, CI checks and chaos tests (architecture §7; rules.md B.2).
- **Consequences:** Availability of *scanning* is lower than availability of the *web app* by design. Operational burden: canaries and fixtures must be maintained. A paused platform is a better outcome than a wrong report.
- **Revisit when:** Never to weaken. May add more guardrails.

### DEC-003 — Five-state Check Result model; no default pass
- **Decision:** `PASSED | FAILED | NOT_ASSESSED | NOT_APPLICABLE | ERROR`, exactly one per check; reason/error codes required for the last three non-pass states. DB constraints enforce it. Scan status `COMPLETE_WITH_GAPS` exists to surface gaps.
- **Consequences:** More states in UI and reports; essential for the "not assessed ≠ passed" requirement in the brief.

### DEC-004 — Severity and confidence are separate
- **Decision:** Two independent fields, both always visible. Confidence scale `DETERMINISTIC/HIGH/MEDIUM/LOW`. Severity scale `CRITICAL…INFO`.
- **Consequences:** A critical-but-low-confidence item is shown as such; triage uses both.

### DEC-005 — Categorical summary; no score in MVP
- **Context:** Brief warns against approval percentages; scores can hide missing checks.
- **Decision:** Four categories only (Critical findings, Warnings, Passed checks, Not assessed) plus coverage panel. No numeric score.
- **Revisit when:** User research shows a score is required *and* a transparent, platform-specific, gap-aware method can be defined.

### DEC-006 — Static-first MVP; dynamic analysis deferred
- **Decision:** Runtime/dynamic checks are Phase 3. Any rule that needs runtime evidence is `NOT_ASSESSED: REQUIRES_DYNAMIC`.
- **Consequences:** Lower cost and risk; disclosure-consistency findings remain verification requests.

### DEC-007 — Both platforms in MVP, with explicit capability matrix
- **Decision:** Android and iOS ship together with unequal depth, documented in PRD §8. Unavailable checks are marked, not hidden.
- **Risk:** iOS depth on Linux may disappoint → mitigated by SPIKE-01 and honest coverage panel.

### DEC-008 — iOS input: IPA only in MVP
- **Status:** PROVISIONAL. **Context:** Source ZIP/xcarchive adds value but adds parsing surface and sensitivity.
- **Decision:** IPA only in MVP; source ZIP and `.xcarchive` in Phase 2. UI states that App Store–downloaded (encrypted) IPAs cannot be binary-analysed.
- **Revisit when:** SPIKE-01 and pilot feedback.

### DEC-009 — Scanner strategy and MobSF/GPL handling
- **Status:** PROVISIONAL, **blocked on counsel review (SPIKE-LIC)**.
- **Context:** MobSF is GPL-3.0 (F-06) and strong for broad static analysis, but it is a general scanner, a commoditised area (PRD §1).
- **Decision:** Core correctness comes from AppReady's own deterministic parsers and rule engine. MobSF is an **optional, replaceable adapter**: unmodified upstream image, pinned version/digest, separate container, REST-only, its output tagged `EXTERNAL_TOOL` and preserved raw. No linking, no modification, no bundling into distributed artifacts until counsel confirms obligations for hosted and (later) self-hosted distribution. Licence notices maintained in `THIRD_PARTY.md`.
- **Consequences:** Product does not depend on MobSF being usable. Slightly more own-parser work.
- **Revisit when:** Legal memo; MobSF licensing or capability changes.

### DEC-010 — Application stack
- **Decision:** Next.js + TypeScript + Tailwind (web); FastAPI + Pydantic v2 on Python 3.12 (API/workers); PostgreSQL 16+. Exact versions pinned at implementation time (not copied from docs).
- **Alternatives:** Vite SPA (simpler frontend), Go backend (but weaker mobile-binary tooling).

### DEC-011 — Postgres-backed job queue
- **Decision:** Jobs live in PostgreSQL (SKIP LOCKED, lease + heartbeat, outbox). Celery+Redis not used for MVP.
- **Rationale:** Single source of truth with scan state; fewer ways to lose or duplicate work; easier invariant checking.
- **Revisit when:** Sustained queue throughput or latency limits.

### DEC-012 — Storage, encryption, key model
- **Decision:** S3-compatible object storage with separate `quarantine`, `validated`, `reports` buckets; SSE-KMS plus per-tenant data keys (envelope); presigned URLs bound to key/method/short expiry; TLS everywhere.

### DEC-013 — Sandbox technology
- **Status:** PROVISIONAL. **Decision:** Ephemeral containers with gVisor-class runtime, read-only rootfs, no network, resource limits. **SPIKE-04** compares microVMs; if hostile fixtures breach or stress isolation, upgrade to microVMs before launch.

### DEC-014 — AI: explain only, structured input only
- **Decision:** LLM output is never evidence and cannot create or modify findings, severity, confidence or status (DB role separation + constraint). Input = redacted allow-listed fields; no binaries/source/raw logs by default. Output must pass schema validation and citation checks. Failure ⇒ "AI explanation unavailable" plus curated remediation from the rule catalogue (a labelled absence, not a substitute verdict).
- **Consequences:** Less "creative" AI, much lower hallucination risk.

### DEC-015 — Versioned, signed Rule Packs
- **Decision:** Rules are data with sources, effective dates, `last_verified_at`, fixtures; packs are signed; scans pin the pack; staleness is surfaced; `[VERIFY]` rules are `DRAFT_BLOCKED`.

### DEC-016 — Hosting: cloud first, self-host later
- **Decision:** Hosted SaaS in MVP; self-hosted/private in Phase 3 using the same images. Region: see DEC-023.
- **Evidence needed:** Interviews on IP/confidentiality blockers (brief H-6).

### DEC-017 — Multi-tenancy
- **Decision:** `org_id` on every tenant table, PostgreSQL RLS, per-request `SET LOCAL`, tenant-prefixed object keys. Present from MVP even though team UI is Phase 2.

### DEC-018 — Authentication approach
- **Status:** PROPOSED. **Proposal:** OIDC provider (managed or self-hosted) with magic link + Google/GitHub + TOTP MFA; no home-grown password storage. **Needs:** provider choice and cost/self-host compatibility check.

### DEC-019 — Retention defaults
- **Status:** PROVISIONAL. **Decision:** Artifacts deleted after 30 days by default (org-configurable 0–365); reports/findings kept until the user deletes them; deletion receipts. `[ASSUMPTION]` — validate in interviews.

### DEC-020 — External lookups and telemetry are opt-in
- **Decision:** OSV lookups, AI explanations and product telemetry default **off** per org; the UI states exactly what is sent. A disabled lookup yields `NOT_ASSESSED: INPUT_MISSING`-style reasons ("vulnerability lookup disabled by your organisation") rather than silent omission.

### DEC-021 — Canary-gated engines
- **Decision:** Each platform's engines must pass the canary suite (incl. negative control) at deploy/start/hourly; failure pauses that platform (PRQ-005). Canary expected results are versioned with the rule pack.

### DEC-022 — Pricing  `OPEN`
Brief's INR 999 audit / INR 2,999 agency hypotheses are test values only. Decide after paid-pilot evidence (PRD §11).

### DEC-023 — Region / data residency  `OPEN`
Hosting region, subprocessor list and applicable data-protection obligations to be decided with counsel and customer input.

### DEC-024 — Product name / trademark  `OPEN`
"AppReady AI" is unchecked for trademark/domain conflicts. Do not publish branding assets until cleared.

### DEC-025 — Document set and canonical sources
- **Decision:** `PRD.md` owns glossary/enums/capability matrix/phases; `FRD.md` owns functional behaviour and NFRs; `architecture.md` owns components/data/API/threats; `rules.md` owns the rule catalogue (Part A) and engineering rules (Part B); `Design.md` owns UX/design system; `memory.md` owns current state; `decision.md` owns decisions.

### DEC-026 — ClamAV antivirus container boundary (GPL-2.0) `NEEDS LEGAL SIGN-OFF`
- **Status:** PROVISIONAL (`needs-human`).
- **Decision:** `clamav/clamav:stable` (GPL-2.0) is deployed strictly as an **unmodified, separate container** (`infra/docker-compose.yml`), never linked, imported, or bundled into AppReady Python/Node artifacts. The worker communicates solely over `clamd`'s TCP socket (`PING`, `VERSION`, `INSTREAM`). Counsel sign-off on GPL-2.0 process-isolation boundary is required before production/SaaS distribution.

### DEC-027 — Sandbox upload & parse size limit (`220 MiB` vs provisional `1 GiB`)
- **Status:** ACCEPTED.
- **Decision:** Reconcile `FR-UPL-005`'s provisional `[ASSUMPTION]` 1 GiB cap to **220 MiB** (`MAX_BODY_BYTES = 220 * 1024 * 1024`) inside the `sandbox_probe` container (`tmpfs /tmp: 3072m`, `mem_limit: 3584m`, child `RLIMIT_AS=768 MiB`, `RLIMIT_CPU=30s`, wall timeout `35s`). Calibrated against `sh.haven.app_10171.apk` (`201.4 MB` compressed, `2.47 GB` uncompressed: `peak_rss=212.5 MiB`, `vm_peak=216.8 MiB`, `wall=22.2s` intake / `19.7s` extract); `512m`/`1536m` tmpfs failed with `ENOSPC` so tmpfs was raised to `3072m`. Uploads are streamed in `1 MiB` chunks to a `0o700` per-request `/tmp/req-*` file; payloads > 220 MiB fail immediately with HTTP 413 -> `SandboxExecutionError` (`ERROR`). Raising this to 1 GiB later requires proportionally larger tmpfs/RAM.

---

## Open verification items (feed Phase 0)
| Ref | Item | Owner role |
|---|---|---|
| V-01 | Read Apple "Upcoming requirements" full page for iOS deployment target (F-03) | Rules lead |
| V-02 | Resolve 16 KB deadline conflict from Play Console help (F-05) | Rules lead |
| V-03 | Extract Apple's commonly-used SDK list from Apple's page | Rules lead |
| V-04 | Confirm Play/Apple field requirements for XPL-001/003/005/007 | Rules lead |
| V-05 | Licence audit of every adopted parser; MobSF GPL position | Counsel + Tech lead |
| V-06 | Verify MobSF current version and Linux IPA capability | Tech lead |
| V-07 | Trademark/domain check for "AppReady AI" | Founder |
