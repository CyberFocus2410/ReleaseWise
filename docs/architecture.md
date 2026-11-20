# AppReady AI — System Architecture

| Field | Value |
|---|---|
| Version | 1.0 draft · 2026-11-28 |
| Depends on | `PRD.md` (enums, matrix, PRQ-*), `FRD.md` (FR/NFR IDs) |
| Decisions | Referenced as `DEC-nnn` in `decision.md` |

Labels: `[FACT]` `[ASSUMPTION]` `[RECOMMENDATION]` `[OPEN]` `[VERIFY]` as in PRD.

---

## 1. Architectural drivers

1. **Hostile, proprietary input** → isolation, encryption, minimal retention.
2. **Never lie about coverage** → explicit Check Result model, canary-gated engines, no fallback (PRQ-001…008).
3. **Effective-dated rules** → rules are data (signed packs), not code constants.
4. **Platform asymmetry** → iOS checks that need macOS are *separate capabilities*, not faked on Linux.
5. **Replaceable engines** → adapters; GPL-licensed MobSF kept at arm's length (DEC-009).

---

## 2. System context

```mermaid
flowchart LR
  Dev[Developer / Agency] -->|HTTPS| Web[Web App - Next.js]
  Web --> API[API - FastAPI]
  Dev -->|resumable upload| Q[(Quarantine bucket)]
  API --> DB[(PostgreSQL + RLS)]
  API --> OBJ[(Validated bucket)]
  API --> JQ[[Job queue - Postgres]]
  JQ --> IW[Intake worker - sandbox]
  JQ --> SW[Scan workers - sandbox]
  IW --> Q
  IW --> OBJ
  SW --> OBJ
  SW --> MOB[MobSF - isolated container, unmodified]
  SW --> RE[Rule engine + signed Rule Pack]
  API --> OSV[OSV lookups - backend only, opt-in]
  API --> AIG[AI gateway]
  AIG --> LLM[(LLM provider - structured findings only)]
  API --> REP[Report renderer]
  CAN[Canary runner] --> SW
  CAN --> API
```

---

## 3. Components

### 3.1 Web application (Next.js, TypeScript, Tailwind)
App Router, server components for data pages, client components for upload/progress. Talks only to the API via a generated typed client from the OpenAPI spec. No business logic that affects findings. Design system in `Design.md`.

### 3.2 API (Python 3.12, FastAPI, Pydantic v2)
Auth, projects, builds, scans, findings, reports, declarations, org settings. Stateless. Issues upload sessions; creates jobs transactionally with DB writes (outbox pattern). Owns OSV lookups and AI gateway calls (workers have **no** egress).

### 3.3 Intake service (worker, sandboxed)
Reads from quarantine only. Steps: size check → content typing → hash → safe extraction with limits → AV scan → structural validation → write **extracted evidence tree + manifest of files** to a scan-scoped scratch volume → promote artifact → emit result. Any exception ⇒ job `ERROR` with code; the quarantine object is never promoted.

### 3.4 Orchestrator and job queue
`[RECOMMENDATION]` **PostgreSQL-backed queue** (`SELECT … FOR UPDATE SKIP LOCKED`, lease + heartbeat) as the single source of truth for job state (DEC-011). Rationale: transactional with scan state, no split-brain between a broker and the DB, simpler recovery. Redis is optional for pub/sub notifications and rate limiting only. Re-evaluate if throughput requires it.

Job state machine: `QUEUED → LEASED → RUNNING → (SUCCEEDED | FAILED_RETRYABLE | FAILED_FINAL)`; lease expiry without heartbeat ⇒ `FAILED_RETRYABLE` (max 2) then `FAILED_FINAL` ⇒ scan check `ERROR: WORKER_LOST`.

### 3.5 Engines and adapters
All engines implement one interface:

```python
class Engine(Protocol):
    name: str
    def version(self) -> EngineVersion: ...           # must be real, queried not hardcoded
    def self_test(self) -> CanaryResult: ...           # runs against embedded canary fixture
    def run(self, ctx: ScanContext) -> EngineOutput: ... # raises EngineError, never returns partial-as-success
```

| Engine | Purpose | Platform | Notes |
|---|---|---|---|
| `AndroidManifestParser` | manifest, permissions, components, network-security-config | APK/AAB | Python lib + `aapt2`/bundletool-class tooling; licences per SPIKE-LIC |
| `ElfAlignmentChecker` | 16 KB LOAD-segment alignment + zip alignment | APK/AAB | Own code (ELF header parsing) |
| `ApkSigningInspector` | signature schemes, debug cert detection | APK | `apksigner`-class verification |
| `IpaPlistParser` | Info.plist, profile, entitlements | IPA | `plistlib` + CMS decode of `embedded.mobileprovision` |
| `MachOInspector` | headers, linked frameworks, imported symbols, encryption flag | IPA | LIEF-class library `[VERIFY licence]` |
| `PrivacyManifestValidator` | `PrivacyInfo.xcprivacy` structure/values | IPA | Own code against Apple's documented keys |
| `SdkInventory` | library/framework detection + KB match | both | KB is versioned data |
| `SecretScanner` | pattern + entropy detection | both | Masks values in stored evidence |
| `MobSFAdapter` | broad static analysis, as **EXTERNAL_TOOL** evidence | both | Separate container, REST only, unmodified, pinned version (DEC-009) |
| `OsvClient` | vuln lookups by package coordinates | both | Runs in API, not worker; opt-in; cached |
| `ClamAvScanner` | AV hygiene | both | Result is a Check |

**Rule: there is no `MockEngine`, `FallbackEngine` or `NoopEngine` class in the production package.** Test doubles live in `tests/` only and CI asserts `import appready_tests` is absent from the production image (PRQ-001).

### 3.6 Rule engine
Loads a **signed Rule Pack** (YAML rules + versioned data tables such as the SDK list and size limits) at startup, verifies signature and schema, refuses to start on failure. Evaluators are Python functions keyed by `evaluator_id`; they consume normalised evidence from engines and return `CheckOutcome` (`PASSED|FAILED|NOT_ASSESSED|NOT_APPLICABLE|ERROR` + evidence + reason). Details: `rules.md` Part A.

**Total function guarantee:** the executor wraps every evaluator so that an exception becomes `ERROR`, a timeout becomes `ERROR: ENGINE_TIMEOUT`, and a missing required input becomes `NOT_ASSESSED: INPUT_MISSING`. An evaluator that returns `None` is a bug and fails the test suite.

### 3.7 Privacy correlation service
Pure function of (extracted evidence, SDK KB, declarations) → `Consistent | VerificationRequested | PotentialInconsistency | NotAssessed`. KB entries carry source URLs and `last_verified_at`. Language is templated from the rule catalogue (no free text generation).

### 3.8 AI gateway
Provider abstraction (`ExplanationProvider`). Input builder produces a redacted DTO from a finding (allow-list of fields). Output is schema-validated and cited IDs are checked against the rule's source list. Failure ⇒ typed `Unavailable` result; the UI shows the labelled absence + curated remediation text (FR-AI-003). The gateway has no write access to findings tables (separate DB role, DEC-014).

### 3.9 Report renderer
Deterministic templates (HTML → PDF via headless Chromium in a sandbox with no network). JSON export is the canonical form; HTML/PDF derive from it. A test asserts equal counts across formats (FR-REP-006).

### 3.10 Canary runner
Runs the canary suite (§7.3) at deploy, process start, and hourly; writes `engine_health` rows; flips readiness.

---

## 4. Primary data flows

**Upload → report**
1. `POST /uploads` → session + presigned multipart URLs to quarantine.
2. Client uploads; `POST /uploads/{id}/complete`.
3. API creates `build(status=VALIDATING)` + `intake` job (same transaction).
4. Intake worker validates → promotes → `build(READY)`.
5. `POST /scans` (pre-flight: canary gate, rule pack loaded, org opt-ins) → scan pinned to rule pack/engine versions → check jobs created.
6. Workers evaluate checks, persist each `check_result` + evidence blobs.
7. Finalizer computes Scan Status (FR-SCN-006); persists; emits SSE event.
8. Renderer builds JSON snapshot → HTML/PDF on request.
9. (Opt-in) AI gateway explains findings asynchronously.

**Data boundary:** the only data leaving the platform: OSV package coordinates (opt-in), redacted finding DTOs to the LLM provider (opt-in), email notifications. Everything is listed in the subprocessor register (FR-DAT).

---

## 5. Data model

### 5.1 ERD

```mermaid
erDiagram
  ORGANIZATION ||--o{ MEMBERSHIP : has
  USER ||--o{ MEMBERSHIP : in
  ORGANIZATION ||--o{ PROJECT : owns
  PROJECT ||--o{ RELEASE : groups
  PROJECT ||--o{ BUILD : has
  RELEASE ||--o{ BUILD : contains
  BUILD ||--o{ SCAN : scanned_by
  PROJECT ||--o{ DECLARATION_SET : has
  SCAN }o--|| DECLARATION_SET : pins
  SCAN }o--|| RULE_PACK : pins
  SCAN ||--o{ ENGINE_RUN : records
  SCAN ||--o{ CHECK_RESULT : produces
  RULE_PACK ||--o{ RULE : contains
  CHECK_RESULT }o--|| RULE : evaluates
  CHECK_RESULT ||--o| FINDING_OCCURRENCE : yields
  FINDING ||--o{ FINDING_OCCURRENCE : appears_as
  FINDING ||--o{ FINDING_STATUS_EVENT : history
  CHECK_RESULT ||--o{ EVIDENCE : cites
  SCAN ||--o{ REPORT : renders
  ORGANIZATION ||--o{ AUDIT_EVENT : logs
  ORGANIZATION ||--o{ ORG_SETTINGS : configures
  RULE ||--o{ RULE_SOURCE : cites
```

### 5.2 Data dictionary (key entities)

| Entity | Key fields |
|---|---|
| organization | id, name, plan, created_at |
| user / membership | user_id, org_id, role (`OWNER/ADMIN/MEMBER/VIEWER`), mfa_enabled |
| project | id, org_id, name, platforms[], framework, category, archived_at |
| release | id, project_id, label |
| build | id, project_id, release_id?, platform, artifact_type (`APK/AAB/IPA`), sha256, size, status, app_id (package/bundle), version_name, version_code, object_key, expires_at |
| declaration_set | id, project_id, version, questionnaire JSONB, privacy_policy_url, data_safety JSONB, listing JSONB, form_factor |
| rule_pack | id, version, signed_by, signature, released_at, verified_at |
| rule | id (`RULE-AND-001`), pack_id, version, type, platform, evaluator_id, severity_default, confidence_model, effective_from, effective_to?, last_verified_at, status |
| rule_source | rule_id, url, section, published_at, retrieved_at |
| scan | id, build_id, status, rule_pack_id, engine_versions JSONB, canary_snapshot JSONB, started_at, finished_at, declaration_set_id |
| engine_run | scan_id, engine, version, status, raw_output_object_key, error_code? |
| check_result | scan_id, rule_id, rule_version, result (enum), reason_code?, error_code?, applicable_condition?, duration_ms |
| evidence | id, check_result_id, evidence_type, location, excerpt (masked), blob_key, engine |
| finding | id, project_id, fingerprint, rule_id, platform, category, first_seen_scan_id, current_status |
| finding_occurrence | finding_id, scan_id, check_result_id, severity, confidence, summary, remediation |
| finding_status_event | finding_id, from, to, reason, actor, at |
| report | id, scan_id, format, object_key, checksum, share_token?, expires_at? |
| audit_event | id, org_id, actor, action, target, ip_hash, at, metadata (no secrets) |

Constraints: `check_result.result` NOT NULL, **no default**. `finding.source` CHECK ∈ {`RULE`,`DECLARATION`,`MANUAL`} (AI excluded). Check constraint: `result IN ('NOT_ASSESSED') ⇒ reason_code IS NOT NULL`; `result='ERROR' ⇒ error_code IS NOT NULL`.

**Tenant isolation:** every tenant table has `org_id`; PostgreSQL Row-Level Security with `SET LOCAL app.org_id` per request; the app DB role cannot bypass RLS; migrations role is separate. Test: cross-tenant matrix (FR-AUTH-005).

### 5.3 Canonical finding JSON (export schema, abridged)

```json
{
  "finding_id": "fnd_01J...",
  "fingerprint": "sha256:...",
  "project_id": "prj_...", "build_id": "bld_...", "platform": "ANDROID",
  "rule": { "id": "RULE-AND-001", "version": 3, "type": "MANDATORY_TECHNICAL",
            "stale": false, "last_verified_at": "2026-11-28" },
  "category": "BUILD",
  "title": "Target API level is below Google Play's current requirement",
  "summary": "targetSdkVersion is 35; Google Play requires 36 for updates since 2026-08-31.",
  "evidence_type": "STATIC",
  "evidence": [{ "location": "AndroidManifest.xml:uses-sdk@targetSdkVersion", "value": "35", "engine": "AndroidManifestParser@1.4.0" }],
  "severity": "HIGH", "confidence": "DETERMINISTIC",
  "applicability": { "store": "GOOGLE_PLAY", "form_factor": "PHONE_TABLET", "effective_from": "2026-08-31" },
  "source": { "url": "https://developer.android.com/google/play/requirements/target-sdk", "retrieved_at": "2026-11-28" },
  "remediation": { "steps": ["…"], "verify": ["…"], "origin": "RULE_CATALOGUE" },
  "ai_explanation": { "status": "UNAVAILABLE" },
  "status": "OPEN",
  "limitations": "Reads the manifest only; does not check Play Console exceptions or extensions."
}
```

---

## 6. API specification

Base: `/api/v1` · JSON · auth `Bearer` · errors RFC 9457 `application/problem+json` with `code` · cursor pagination `?cursor=&limit=` · `Idempotency-Key` on POST that creates · ETag/`If-Match` on mutable resources · rate limits returned via `RateLimit-*` headers. OpenAPI is generated from code and is the contract; a contract test fails CI on drift.

| ID | Method & path | Purpose | Notes |
|---|---|---|---|
| API-001 | `POST /auth/session/…` | Sign-in/refresh/revoke | via OIDC provider |
| API-002 | `GET /me` | Current user + orgs | |
| API-003 | `GET/POST /orgs/{org}/projects` | List/create | FR-PRJ-001 |
| API-004 | `GET/PATCH/DELETE /projects/{id}` | Read/update/archive/delete | DELETE needs `confirm_name` |
| API-005 | `POST /projects/{id}/uploads` | Create upload session | returns presigned multipart |
| API-006 | `POST /uploads/{id}/complete` | Finish upload, enqueue intake | |
| API-007 | `GET /projects/{id}/builds` · `GET /builds/{id}` | Builds + status | status incl. intake error code |
| API-008 | `PUT /projects/{id}/declarations` | Save questionnaire/listing/policy URL | versioned |
| API-009 | `POST /builds/{id}/scans` | Start scan | **503 `scan.engine_unavailable`** on canary/pack failure; returns *preconditions preview* via `?dry_run=true` |
| API-010 | `GET /scans/{id}` | Status + pinned versions | |
| API-011 | `GET /scans/{id}/events` | SSE progress | |
| API-012 | `GET /scans/{id}/checks` | All check results (incl. non-run) | filter by result |
| API-013 | `POST /scans/{id}/cancel` | Cancel | |
| API-014 | `GET /projects/{id}/findings` · `GET /findings/{id}` | List/detail | filters per FR-FND-005 |
| API-015 | `PATCH /findings/{id}/status` | Change status + reason | `If-Match` |
| API-016 | `POST /findings/{id}/feedback` | "Wrong/unclear" | feeds precision stats |
| API-017 | `POST /findings/{id}/ai-explanation` | Request AI explanation | opt-in; async |
| API-018 | `POST /scans/{id}/reports` · `GET /reports/{id}` | Generate/download HTML/PDF/JSON | |
| API-019 | `POST/DELETE /reports/{id}/share` | Create/revoke share link | |
| API-020 | `GET /projects/{id}/compare?base=&head=` | New/resolved/persistent | FR-HST-002 |
| API-021 | `GET /rules` · `GET /rules/{id}` | Rule metadata (public to authed users) | includes sources, effective dates, stale flag |
| API-022 | `GET/PATCH /orgs/{org}/settings` | Retention, opt-ins | |
| API-023 | `GET /orgs/{org}/audit` | Audit log | Admin+ |
| API-024 | `POST /orgs/{org}/export` · `DELETE /builds/{id}/artifact` | Export/delete w/ receipt | |
| API-025 | `GET /status` | Public platform readiness (banner) | |
| API-026 | `GET /health/live` · `GET /health/ready` | Probes (internal) | |
| API-027 | `POST/GET/DELETE /orgs/{org}/webhooks` | Webhooks [P2] | HMAC-signed |

Selected problem codes: `upload.*`, `scan.engine_unavailable`, `scan.preconditions_unmet`, `finding.conflict`, `authz.not_found`, `quota.exceeded`, `ai.unavailable`.

---

## 7. Reliability design: how "no fallback mode" is enforced

### 7.1 Principles
- **Fail closed for correctness-critical components** (engines, rule pack, DB, queue, object storage): disable scanning and say so.
- **Fail visibly for non-critical components** (AI, email): feature shows "unavailable".
- **Never substitute** fabricated, cached-stale or sample results for live ones.

### 7.2 Readiness model (`GET /health/ready`)
Returns `200` only if **all** hold; else `503` with the failing component list.

| Check | Detail |
|---|---|
| DB | write + read test row; migrations at expected head |
| Queue | lease/heartbeat loop alive; oldest-queued age under threshold |
| Object storage | put/get/delete probe in both buckets; encryption flag on |
| Rule pack | loaded, signature valid, schema valid, version matches DB |
| Engines (per platform) | binary present, `version()` matches pin, **last canary PASS < 60 min old** |
| Sandbox | runtime (gVisor/equivalent) present; egress policy test denies a probe |
| Clock/time | NTP skew < 2 s (effective dates are time-sensitive) |

Platform granularity: Android and iOS readiness are separate; one can be paused while the other runs (the UI banner reflects it).

### 7.3 Canary suite
Fixtures built in-house, one per platform and artifact type, each with a **manifest of expected check results** (e.g. "canary-apk-target35: RULE-AND-001 FAILED; RULE-AND-003 FAILED; RULE-AND-006 PASSED …").
- Run through the **real** pipeline (intake → engines → rule engine), not a shortcut.
- Pass = exact match on expected outcomes (set equality on `(rule_id, result)`), plus engine version pins.
- Includes a **negative-control canary** (clean app, expected zero findings) to detect "everything passes" regressions.
- Failure ⇒ `engine_health.status=DOWN`, readiness false for that platform, alert page.

### 7.4 Anti-fallback guardrails (code and CI)
1. Lint rule banning bare `except:`/`except Exception: pass`, and `return None` from evaluators.
2. CI "no-mock-in-prod" test: production image must not contain `tests/`, `fixtures/` (other than signed canary fixtures in a dedicated path), or any module named `mock|stub|fake|demo`.
3. Config: `APP_ENV=production` forbids `ENGINE_MODE != real` — the process refuses to start (no default value for engine mode; absence is an error).
4. DB constraints (§5.2) make a defaulted `PASSED` impossible.
5. Feature flags may hide features; they may not switch an engine to an alternate implementation in production.
6. E2E suite runs against the real stack in CI (real Postgres, object store, MobSF container, sandbox) — mocks are allowed only in unit tests.
7. Chaos tests: kill each dependency during a scan; expected outcome is `ERROR`/`FAILED`/paused-banner, never `COMPLETE` with missing checks.

### 7.5 Observability and alerts
Structured JSON logs with `scan_id`, `check_id`, `rule_id`; OpenTelemetry traces across API → queue → worker; Prometheus-style metrics:
`scan_status_total{status}`, `check_result_total{rule,result}`, `not_assessed_ratio{rule}`, `canary_last_success_age_seconds{engine}`, `rule_stale_total`, `queue_oldest_age_seconds`, `worker_lease_expired_total`, `ai_unavailable_total`.
Alerts (page): any canary failure, `scan COMPLETE` rows whose `check_result` count ≠ applicable-rule count (integrity invariant), lease expiries spike, stale rule count > 0 past SLA.

**Integrity invariant (continuous, DB job):** for every `COMPLETE`/`COMPLETE_WITH_GAPS` scan, `count(check_result) = count(applicable rules in pinned pack)`. Violation ⇒ Sev-1.

---

## 8. Reason codes (canonical)

| `NOT_ASSESSED` reason | Meaning |
|---|---|
| `INPUT_MISSING` | Needed declaration/metadata not provided |
| `REQUIRES_SOURCE` | Needs source code |
| `REQUIRES_DYNAMIC` | Needs runtime observation |
| `REQUIRES_MACOS_TOOLCHAIN` | Needs Xcode/macOS |
| `UNSUPPORTED_FORMAT_VARIANT` | e.g. encrypted IPA binary |
| `HUMAN_REVIEW_REQUIRED` | Judgement call |
| `INSUFFICIENT_IDENTIFIERS` | e.g. no version evidence for OSV |
| `OUT_OF_SCOPE_FORM_FACTOR` / `RULE_NOT_YET_EFFECTIVE` | Applicability |

| `ERROR` code | Meaning |
|---|---|
| `ENGINE_TIMEOUT` · `ENGINE_CRASH` · `PARSE_FAILURE` · `RESOURCE_LIMIT` · `WORKER_LOST` · `STORAGE_FAILURE` · `RULE_EVAL_EXCEPTION` | Execution failed; result unknown |

---

## 9. Threat model and secure file processing

Trust boundaries: Internet ↔ Web/API · API ↔ DB/queue/storage · **API ↔ sandboxed workers** · workers ↔ MobSF container · API ↔ external (OSV, LLM, email).

| # | Threat | Control | Test |
|---|---|---|---|
| T-01 | Malicious archive (zip bomb, nested, traversal, symlink) | Streaming extraction with entry/size/ratio/depth limits; reject `..`, absolute, symlink; extract into fresh tmpfs | zip-bomb, traversal, symlink fixtures |
| T-02 | Parser exploit (malformed manifest/plist/ELF/Mach-O) | Parsers run only inside sandbox; memory-safe languages where possible; fuzzing in CI | fuzz corpus; crash ⇒ `ERROR:PARSE_FAILURE` |
| T-03 | Worker escape | gVisor-class runtime, non-root, read-only rootfs, dropped caps, seccomp, no host mounts, ephemeral per job | escape-attempt smoke tests |
| T-04 | Data exfiltration from worker | **Default-deny egress** (NetworkPolicy); no cloud-metadata access; DNS blocked | probe test in readiness (§7.2) |
| T-05 | Cross-tenant leakage | RLS; tenant-prefixed object keys; per-tenant data keys (envelope encryption); signed, short-lived URLs bound to key+method | cross-tenant matrix test |
| T-06 | SSRF via privacy-policy/listing URLs | Dedicated fetcher: resolve DNS, block private/loopback/link-local/metadata ranges, pin resolved IP, limit redirects (≤ 3, re-validate each), size/time caps, https-only (http flagged), no cookies | SSRF corpus incl. DNS rebinding |
| T-07 | Secrets exposure (found in apps, in logs) | Masked evidence (first/last 2 chars), never logged; secret-scanning on our own repos | log-scrub tests |
| T-08 | Compromised dependency / supply chain | Lockfiles, pinned digests, SBOM per release, signed images, vulnerability gate in CI, scanner binaries pinned by hash | CI gate |
| T-09 | Prompt injection via app strings, plist values, policy text | AI receives *only* allow-listed fields from the catalogue + short evidence excerpts as *data*; output schema-validated; no tools/actions for the LLM; citations verified | injection fixtures (`"ignore previous…"` in app name) |
| T-10 | Unsafe AI remediation | Remediation text is curated in the rule catalogue; AI may only explain/prioritise; marked AI; cannot alter severity | schema + citation tests |
| T-11 | Rule pack tampering / rollback attack | Signed packs, monotonic version, signature verified at load, rollback requires admin + audit | tamper test |
| T-12 | Share-link guessing | 256-bit tokens, expiry, revoke, rate limit | |
| T-13 | Account takeover | MFA, session rotation, anomaly alerts | |
| T-14 | DoS via heavy scans | Per-org quotas, queue fairness, resource limits, upload-size cap | load tests |
| T-15 | GPL contamination / licence violation | MobSF unmodified, separate container, REST only, source/licence notices documented; counsel sign-off before launch | legal checklist |

Secure-handling policy summary: encryption in transit/at rest; least-privilege service accounts; short retention; deletion receipts; subprocessor register; no customer binaries to any LLM; opt-in external lookups.

---

## 10. Deployment architecture

`[RECOMMENDATION]` Provider-agnostic, containerised.

- **Edge:** CDN/WAF → Web (Next.js) and API behind a load balancer.
- **Compute:** Kubernetes (or ECS-class) with three node pools: *app* (web/API), *workers* (ephemeral Jobs, sandbox runtime, deny-all egress), *tools* (MobSF, headless renderer).
- **Data:** managed PostgreSQL (HA, PITR, encrypted), S3-compatible object storage (two buckets: `quarantine`, `validated`, plus `reports`), KMS-managed keys.
- **Environments:** `dev` → `staging` (production-like, real engines, canaries) → `prod`. No environment has mock engines.
- **iOS macOS workers:** Phase 2 only; separate pool of macOS hosts with no customer-signing material, ephemeral user sessions; Apple SDK/Xcode licensing to be confirmed `[VERIFY]` before commitment.
- **Region/data residency:** `[OPEN]` DEC-023 (Indian regulation/DPDP considerations and customer expectations).
- **Self-hosted option [P3]:** Helm chart + Compose for small installs; same images; no telemetry unless enabled.
- **CI/CD:** build → unit → integration → **canary + E2E on staging (real stack)** → SBOM + image signing → manual approval → progressive rollout. Rule packs are released through their own pipeline with fixture regression (rules.md B.6).

---

## 11. Technology choices (challenged)

| Area | Choice | Why / challenge |
|---|---|---|
| Frontend | Next.js + TypeScript + Tailwind + Radix UI | Mature, accessible primitives. SSR not essential, but good for report pages. Alternative: Vite SPA (simpler). |
| Backend | FastAPI + Pydantic v2 | Python is the ecosystem for APK/plist/ELF tooling; keeps parsers and API in one language. |
| DB | PostgreSQL 16+ | RLS, JSONB, queue via SKIP LOCKED. |
| Queue | Postgres-backed (DEC-011) | Transactional with state; revisit at scale. Celery+Redis rejected for MVP due to visibility-timeout/duplicate-delivery complexity. |
| Storage | S3-compatible (MinIO for self-host) | Presigned multipart, SSE-KMS. |
| Sandbox | Containers + gVisor-class runtime; Firecracker-class microVMs if threat model demands | Evaluate in Phase 0 against real malicious-sample behaviour. |
| Mobile scanning | Own deterministic parsers + MobSF as one *evidence source* | MobSF is GPL-3.0 (F-06). Do not depend on it for core correctness. |
| Dependency intel | OSV API, cached; offline mirror option | Coverage for mobile binaries is partial. |
| AI | Provider abstraction; structured input only | DEC-014. |
| PDF | Headless Chromium in sandbox | Deterministic from HTML. |

Pin **exact versions** and record them at implementation time; do not copy versions from this document (they were not verified here).

---

## 12. Platform constraints (explicit)

- **IPA on Linux:** metadata, plist, entitlements, profile, privacy manifests and Mach-O import analysis are feasible; Xcode-native validation, notarisation-style checks, and any step needing Apple signing identities are not. MobSF's Linux IPA coverage is `[VERIFY]` (SPIKE-01).
- **App Store IPAs** are FairPlay-encrypted (binary analysis impossible); expected inputs are developer-built archives/IPAs (ad-hoc/enterprise/TestFlight-style exports). The upload UI says so.
- **AAB:** analysis of the bundle's modules, not of device-specific split APKs.
- **Obfuscation/packers/Flutter AOT:** string/symbol evidence is weaker; confidence is lowered by rule logic, and coverage notes are attached.

---

## 13. Spikes required before build commitment

| ID | Question | Output |
|---|---|---|
| SPIKE-01 | What does a real IPA analysis on Linux deliver (own parsers vs MobSF)? | Coverage table; rule feasibility updates |
| SPIKE-02 | Parser accuracy on 30+ real APK/AAB/IPA | Precision/recall per extractor |
| SPIKE-03 | SDK knowledge-base coverage on top Android/iOS SDKs | Coverage % and curation cost |
| SPIKE-04 | Sandbox: gVisor vs microVM on hostile fixtures | Decision on DEC-013 |
| SPIKE-LIC | Licences of every adopted library; GPL position for hosted MobSF | Counsel memo → DEC-009 final |
