# AppReady AI — Functional Requirements Document (FRD)

| Field | Value |
|---|---|
| Version | 1.0 draft · 2026-11-28 |
| Depends on | `PRD.md` (glossary, enums, capability matrix, PRQ-*) |
| ID scheme | `FR-<MODULE>-<nnn>` · NFRs in §13 `NFR-<AREA>-<nnn>` · tests `TST-<FR id>` |
| Phase tag | **[M]** MVP · **[P2]** Phase 2 · **[P3]** Phase 3 |

Each requirement has acceptance criteria (AC) in Given/When/Then form where behaviour is non-trivial. All error responses use RFC 9457 problem+json with a stable `code` (architecture §6).

Global behaviour rules that apply to every module:
- **GR-1** No operation may return success while having silently skipped part of its work.
- **GR-2** Every list is paginated (cursor) and tenant-scoped.
- **GR-3** All state-changing actions write an audit event (FR-OPS-004).
- **GR-4** All user-visible copy follows `Design.md` §8 (language rules).

---

## 1. AUTH — Accounts, sessions, access [M]

| ID | Requirement |
|---|---|
| FR-AUTH-001 | Sign-up/sign-in via email magic link and OAuth (Google, GitHub) through an OIDC abstraction (DEC-018). |
| FR-AUTH-002 | TOTP-based MFA available to all users; enforceable per organisation [P2]. |
| FR-AUTH-003 | Every user belongs to ≥ 1 Organisation (a personal org is auto-created). Roles: `OWNER`, `ADMIN`, `MEMBER`, `VIEWER`. |
| FR-AUTH-004 | Sessions: short-lived access tokens, rotating refresh tokens, revocation on sign-out and password/MFA change. |
| FR-AUTH-005 | Every API call is authorised against `(user, org, role, resource)`; cross-org access returns `404` (not `403`) to avoid existence leaks. |

**AC FR-AUTH-005:** *Given* user A in org 1 and a project in org 2, *when* A requests it by ID, *then* response is 404 and an audit event `authz.denied` is recorded.

Permissions matrix:

| Action | Owner | Admin | Member | Viewer |
|---|:-:|:-:|:-:|:-:|
| Create/delete project | ✔ | ✔ | create only | ✖ |
| Upload build / start scan | ✔ | ✔ | ✔ | ✖ |
| Change finding status | ✔ | ✔ | ✔ | ✖ |
| View findings/reports | ✔ | ✔ | ✔ | ✔ |
| Manage members / org settings / retention | ✔ | ✔ (no owner changes) | ✖ | ✖ |
| Delete artifacts / data export | ✔ | ✔ | ✖ | ✖ |

---

## 2. PRJ — Projects and release workspace [M]

| ID | Requirement |
|---|---|
| FR-PRJ-001 | Create project: name (1–80), platforms (`ANDROID`, `IOS`, both), framework (`NATIVE`, `FLUTTER`, `REACT_NATIVE`, `OTHER`), category (free text + store category list), release context (free text). |
| FR-PRJ-002 | A project holds Builds for each platform; Android and iOS builds of the same release can be grouped under a **Release** label (e.g. "v2.4.0"). |
| FR-PRJ-003 | Edit, archive (soft), restore, and delete (hard, with typed-name confirmation and background purge of artifacts, FR-DAT-003). |
| FR-PRJ-004 | Project overview shows: latest scan per platform, status, counts by Check Result, open findings by severity, coverage gaps count. |

**Edge cases:** duplicate names allowed but warned; a project with no platform selected is rejected (`project.platform_required`); archiving while a scan is running is blocked with `project.scan_in_progress`.

---

## 3. UPL — Artifact upload and intake [M]

| ID | Requirement |
|---|---|
| FR-UPL-001 | Supported inputs: `.apk`, `.aab`, `.ipa`. Everything else is rejected with `upload.unsupported_format` (no best-effort parsing). |
| FR-UPL-002 | Resumable direct-to-storage upload into a **quarantine** bucket; the API never proxies large files. Client shows progress and resumes after network loss. |
| FR-UPL-003 | Intake (in an isolated worker): detect type **by content** (ZIP signature + structure: APK = `AndroidManifest.xml` + `classes*.dex`/resources; AAB = `BundleConfig.pb` + `base/`; IPA = `Payload/*.app/Info.plist`). Extension/MIME mismatch → reject `upload.type_mismatch`. |
| FR-UPL-004 | Compute SHA-256; if the same hash already exists in the project, offer "reuse previous scan?" (never silently reuse). |
| FR-UPL-005 | Enforce limits (per DEC-027): upload ≤ 220 MiB; uncompressed ≤ 4 GiB; ≤ 50 000 entries; ≤ 100:1 compression ratio; nesting depth ≤ 3; no path traversal, absolute paths, or symlinks escaping the root. Violations → `upload.limit_exceeded` (or HTTP 413 / `ERROR` at sandbox). |
| FR-UPL-006 | Malformed/corrupt archive → `upload.malformed` with the parser's stage; never partial results. |
| FR-UPL-007 | Antivirus hygiene scan (e.g. ClamAV) on quarantine objects. Result is recorded as a Check with its own result. A *failed AV engine* → `ERROR`, the build stays quarantined. |
| FR-UPL-008 | Only after intake passes is the object promoted to the *validated* bucket and a Build record `READY` created. |
| FR-UPL-009 | The user can attach **supplementary inputs**: privacy policy URL/text, listing metadata, source ZIP [P2], dependency manifests [P2]. Unsupported supplementary inputs are refused, not ignored. |

**AC FR-UPL-003:** *Given* a renamed ZIP named `app.apk` that contains no `AndroidManifest.xml`, *when* uploaded, *then* intake rejects with `upload.type_mismatch` and no Build is created.
**AC FR-UPL-005:** *Given* a 42 KB zip that expands to 5 GiB, *when* intake runs, *then* extraction aborts at the limit, the worker is destroyed, and the user sees `upload.limit_exceeded (expanded_size)`.

---

## 4. SCN — Scan orchestration [M]

| ID | Requirement |
|---|---|
| FR-SCN-001 | The user starts a scan on a `READY` Build. Preconditions are shown before start: which inputs are missing and which checks will therefore be `NOT_ASSESSED`. |
| FR-SCN-002 | Pre-flight: scanning for the platform is refused if the platform's engine canary is failing (PRQ-005) or the rule pack is not loaded/signed. Error `scan.engine_unavailable`; UI shows the banner. **No reduced-mode scan.** |
| FR-SCN-003 | A scan pins: rule pack version, engine versions, canary status, input hashes. Stored immutably. |
| FR-SCN-004 | Check execution: each applicable Rule runs in a sandboxed worker with CPU/memory/time limits; outcomes recorded individually. |
| FR-SCN-005 | A Check ends in exactly one Check Result (PRD §3). `NOT_ASSESSED` and `ERROR` require a reason code (architecture §8). |
| FR-SCN-006 | Final status: `COMPLETE` iff every applicable check ∈ {PASSED, FAILED}; `COMPLETE_WITH_GAPS` if any applicable check is `NOT_ASSESSED`/`ERROR`; `FAILED` if intake/orchestration failed or ≥ 1 *engine* failed such that fewer than the minimum viable check set ran. |
| FR-SCN-007 | Progress is streamed (SSE or polling) with per-check states. Estimated time shown only from measured historical medians, never invented. |
| FR-SCN-008 | Cancel a queued/running scan; resources are torn down; partial results are **discarded or clearly marked**, never presented as a completed report. |
| FR-SCN-009 | Retry policy: transient infrastructure errors (worker lost) retry up to 2× with the same pinned inputs; deterministic errors (parse failure) do not retry. Every retry is visible in the scan log. |
| FR-SCN-010 | Idempotent start (`Idempotency-Key`) so double-clicks never create duplicate scans. |
| FR-SCN-011 | Scan timeout per platform (provisional 20 min); on expiry the running check → `ERROR: ENGINE_TIMEOUT`. |

**AC FR-SCN-002:** *Given* the Android canary scan failed at 10:00, *when* a user starts an Android scan at 10:05, *then* the API returns 503 `scan.engine_unavailable`, the UI shows "Android scanning is paused: engine verification failed", and no scan row is created.
**AC FR-SCN-006:** *Given* 40 applicable checks of which 38 PASSED/FAILED, 1 NOT_ASSESSED(`INPUT_MISSING`), 1 ERROR(`ENGINE_TIMEOUT`), *then* status is `COMPLETE_WITH_GAPS` and the header lists both gaps.

---

## 5. AND — Android module [M]

Checks are defined in `rules.md` Part A (RULE-AND-*). Functional behaviour:

| ID | Requirement |
|---|---|
| FR-AND-001 | Extract package metadata: applicationId, versionName/versionCode, minSdk, targetSdk, compileSdk where present, ABIs, native libs, signing scheme info, declared features. |
| FR-AND-002 | AAB handling: validate bundle, process the base module and each feature module; findings state which module they came from. |
| FR-AND-003 | Evaluate all applicable RULE-AND-* with the declared form factor (phone/tablet, Wear OS, TV, Automotive, XR) from the project context. If form factor is undeclared and the outcome depends on it → `NOT_ASSESSED: INPUT_MISSING`. |
| FR-AND-004 | Produce SDK/library inventory with a per-item *evidence basis* (package path, `.version` file, manifest metadata) and a coverage statement ("N of M detected libraries identified with version"). |
| FR-AND-005 | Preserve raw engine output as an immutable evidence blob linked from findings. |

**AC FR-AND-003:** *Given* targetSdk 35 and form factor "Wear OS", *then* RULE-AND-001 = `PASSED`. *Given* targetSdk 35 and form factor undeclared, *then* `NOT_ASSESSED: INPUT_MISSING` (not `FAILED`, not `PASSED`).

---

## 6. IOS — iOS module [M]

| ID | Requirement |
|---|---|
| FR-IOS-001 | Parse Info.plist, embedded provisioning profile, entitlements, Mach-O headers/imports, embedded frameworks and their plists/manifests. Binary and XML plists both supported. |
| FR-IOS-002 | Every check that needs Xcode/macOS, source code, or a runtime is `NOT_ASSESSED` with the specific reason code; the report's **Coverage panel** lists them as "needs your own verification" with how to verify (e.g. "Archive → Validate in Xcode"). |
| FR-IOS-003 | Privacy manifest: locate app-level and per-framework `PrivacyInfo.xcprivacy`; validate structure and values (RULE-IOS-002/003/004). |
| FR-IOS-004 | Required-reason API detection is symbol/string-level; the finding must state: "static detection; may miss usages and cannot prove intent." |
| FR-IOS-005 | IPA from the App Store (FairPlay-encrypted binary) → Mach-O analysis not possible: `NOT_ASSESSED: UNSUPPORTED_FORMAT_VARIANT` for binary-dependent checks, metadata checks still run. |

---

## 7. PRV — Privacy and disclosure consistency [M, conservative]

| ID | Requirement |
|---|---|
| FR-PRV-001 | Guided questionnaire (≤ 25 questions): data types collected, purposes, sharing, retention, user controls, account creation, login, ads, purchases, third-party services, tracking. Answers are versioned with the scan. |
| FR-PRV-002 | Optional import of Google Play Data Safety answers (structured form or CSV from the console) and of the Apple privacy answers [P2 import; M manual entry]. |
| FR-PRV-003 | Correlation compares **evidence** (SDKs, permissions, manifests, API usage) with **declarations**. Output is one of: *Consistent (no conflict found)*, *Verification requested*, *Potential inconsistency*, *Not assessed*. |
| FR-PRV-004 | SDK knowledge base entries are curated, versioned, and sourced (SDK → *potential* data types, with a link to the vendor's disclosure page). Missing KB entry → SDK is listed as "unclassified", never assumed benign. |
| FR-PRV-005 | Language rule: findings say "Detected X; verify whether your declaration covers Y." They must not say "you are collecting" or "violates". Enforced by a copy linter in CI (`rules.md` §B.8). |
| FR-PRV-006 | Privacy policy: URL fetched through the SSRF-safe fetcher (architecture §9); checks reachability, HTTPS, non-placeholder, minimum content length. Policy *content* is not legally assessed. Keyword presence checks are labelled heuristic. |

**AC FR-PRV-003:** *Given* an ad SDK from the KB and a questionnaire answer "no advertising", *then* result = *Potential inconsistency* (confidence MEDIUM) with evidence (library path, KB entry) and the verification question. *Given* an unclassified SDK, *then* it appears under "Needs review".

---

## 8. LST — Store listing checklist [M manual input]

| ID | Requirement |
|---|---|
| FR-LST-001 | Forms for Google Play and App Store listing fields (name, short/long description, category, support URL, marketing URL, privacy URL, age rating inputs, keywords [iOS], contact). |
| FR-LST-002 | Upload screenshots/icons for format checks (type, dimensions, alpha channel on iOS icon, file size). Dimension rules come from the versioned rule pack, not code. `[VERIFY]` on implementation. |
| FR-LST-003 | Deterministic checks: length limits, placeholder text ("lorem", "TODO", "test"), empty fields, URL syntax and reachability, mismatched app name vs. package label (warning). |
| FR-LST-004 | Manual-checklist items (review credentials, review notes, in-app account deletion, content rights) are tracked as `MANUAL_CHECKLIST` checks the user ticks; ticked ≠ `PASSED` verified — shown as "Confirmed by user". |

---

## 9. FND — Findings [M]

| ID | Requirement |
|---|---|
| FR-FND-001 | Every finding carries the canonical schema (PRD §3; architecture §5.3): finding ID (stable across scans via fingerprint), rule ID+version, category, title/summary, evidence type + evidence, severity, confidence, applicability, source reference + source/effective date, remediation, status, limitations. |
| FR-FND-002 | Stable fingerprint = hash(rule_id, platform, normalised-location, evidence-key) so the same issue in the next build is the *same finding*. |
| FR-FND-003 | Dedup: identical fingerprints within a scan from multiple engines merge; each engine's evidence stays attached. |
| FR-FND-004 | Status changes (`ACCEPTED_RISK`, `FALSE_POSITIVE`, `NEEDS_REVIEW`, `FIXED`) require a reason text for the first two; carried forward to later builds if the fingerprint matches, and *re-surfaced* if the evidence or rule version changed. |
| FR-FND-005 | Filter/sort by platform, category, severity, confidence, status, rule, engine. Saved filters [P2]. |
| FR-FND-006 | Feedback "this is wrong" on a finding feeds rule precision tracking (`rules.md` §B.9). |
| FR-FND-007 | Findings can never be created by the AI service (DEC-014). Any `source=AI` finding row is a defect (DB constraint). |

---

## 10. REP — Reports [M]

| ID | Requirement |
|---|---|
| FR-REP-001 | **Report header:** project, build identity (hash, version, platform, artifact type), scan date, scan status, **rule pack version, engine versions, canary status**. |
| FR-REP-002 | **Summary** uses four categories only: *Critical findings · Warnings · Passed checks · Not assessed*, with counts per platform. No score, percentage or approval language in MVP (DEC-005). |
| FR-REP-003 | **Coverage panel:** checks run/passed/failed/skipped/unavailable/errored, each non-run check with its reason and how to verify manually. |
| FR-REP-004 | Findings grouped by category and platform with all FR-FND-001 fields. |
| FR-REP-005 | Mandatory limitations block (fixed wording in `Design.md` §8.3): not an official review; no guarantee; static evidence ≠ runtime behaviour; "passed" is check-scoped. Cannot be removed by any plan or option. |
| FR-REP-006 | Exports: HTML (self-contained), PDF, JSON (full schema, machine-readable). The three exports are generated from the same data and a test asserts equivalence of counts. |
| FR-REP-007 | Shareable read-only link with expiry and revoke; redaction option for evidence snippets (secrets always masked). Default: link off. |
| FR-REP-008 | Reports are immutable snapshots; later status changes appear as a separate "current status" overlay, not a rewrite of history. |

---

## 11. HST, TEAM, AI, DAT, OPS

### HST — Scan history and comparison [M basic]
| ID | Requirement |
|---|---|
| FR-HST-001 | Timeline of builds/scans per project and platform. |
| FR-HST-002 | Compare two builds of the same project+platform: **New / Resolved / Persistent / Changed-severity**, plus rule-pack-version differences ("rule changed between scans" is called out so a new finding can be attributed to a new rule, not a code change). |
| FR-HST-003 | Cross-platform view of one Release: Android vs iOS side-by-side for shared categories. |

### TEAM — Team features [P2; org model present from MVP]
| ID | Requirement |
|---|---|
| FR-TEAM-001 | Invite/remove members, assign roles (matrix §1). |
| FR-TEAM-002 | Agency workspace: client labels on projects, branded report cover. |
| FR-TEAM-003 | Comments on findings. |
| FR-TEAM-004 | Webhooks for scan completed/failed (signed, retried, delivery log). |

### AI — Explanations [M]
| ID | Requirement |
|---|---|
| FR-AI-001 | The AI service receives **only** a redacted structured finding (rule ID, title, evidence summary with secrets/PII removed, source excerpt IDs from the rule catalogue) — never binaries, source, or raw logs by default (DEC-014). |
| FR-AI-002 | Output must validate against a JSON schema: `explanation`, `priority_rationale`, `steps[]`, `cited_source_ids[]`. Every cited ID must exist in the rule's source list; otherwise the output is **rejected**, not displayed. |
| FR-AI-003 | If the AI service is down, rejects output, or is disabled by the org: the UI shows "AI explanation unavailable" **plus the curated remediation text from the rule catalogue**. This is a labelled absence, not a fake explanation. |
| FR-AI-004 | AI text is visually marked as AI-generated and never alters severity, confidence or status. |
| FR-AI-005 | Extracted file contents are treated as hostile for prompt injection: they are never concatenated into an instruction channel. |

### DAT — Data lifecycle [M]
| ID | Requirement |
|---|---|
| FR-DAT-001 | Org-level setting: artifact retention (default 30 days `[ASSUMPTION]`, min 0 = delete right after scan, max 365). Reports/findings persist until deleted by the user. |
| FR-DAT-002 | Per-org opt-in toggles: external vulnerability lookups (OSV), AI explanations, product telemetry. Defaults: **off** for all three until the org enables them `[RECOMMENDATION]`. |
| FR-DAT-003 | Deletion is verifiable: object deletion confirmed, DB rows purged, and a deletion receipt (timestamp, object hashes) is available. |
| FR-DAT-004 | Data export (JSON) of an org's projects/findings. |

### OPS — Operability surfaced in product [M]
| ID | Requirement |
|---|---|
| FR-OPS-001 | Public **status banner** driven by readiness: "Android scanning paused", "iOS scanning paused", "Rule pack stale: N rules". |
| FR-OPS-002 | `/health/live` and `/health/ready` (architecture §7). Ready is false unless all correctness-critical dependencies and canaries are healthy. |
| FR-OPS-003 | Admin console (internal): rule pack versions/rollback, canary history, queue depth, failure reasons. |
| FR-OPS-004 | Append-only audit log: authentication, authz denials, upload, scan start/cancel, status changes, export/share, deletion, settings changes. Secrets never logged. |

---

## 12. Edge cases and error catalogue (selected)

| Code | Trigger | User message (pattern) |
|---|---|---|
| `upload.unsupported_format` | Not APK/AAB/IPA | "AppReady supports APK, AAB and IPA files." |
| `upload.type_mismatch` | Content ≠ extension | "This file isn't a valid {type}." |
| `upload.limit_exceeded` | Size/entries/ratio/depth | "File exceeds {limit}." |
| `upload.malformed` | Corrupt archive | "We couldn't read this file ({stage})." |
| `ios.encrypted_binary` | FairPlay-encrypted | "This IPA's binary is encrypted. Binary checks were not assessed; metadata checks ran." |
| `scan.engine_unavailable` | Canary failing / pack missing | "{Platform} scanning is paused while we verify our engine." |
| `scan.timeout` | Exceeded limit | "{check} timed out; marked as an error, not as passed." |
| `rulepack.stale` | Past SLA | "Rule {id} was last verified {date}." |
| `ai.unavailable` | Service down/invalid | "AI explanation unavailable." |
| `authz.not_found` | Cross-tenant ID | 404 generic |

Concurrency: two users changing one finding's status → last-write-wins with `If-Match` ETag; loser gets `409 conflict` with current state.

---

## 13. Non-functional requirements (NFR)

| ID | Requirement | Target (provisional) |
|---|---|---|
| NFR-PERF-001 | API P95 latency (non-scan endpoints) | ≤ 300 ms |
| NFR-PERF-002 | Scan time P50 for ≤ 200 MB build | Android ≤ 10 min · iOS ≤ 15 min |
| NFR-PERF-003 | UI: findings list of 2 000 items remains interactive | virtualised, < 100 ms interaction |
| NFR-SCAL-001 | Horizontal scaling of workers; queue depth alert | scale on depth, not CPU |
| NFR-REL-001 | Availability of web/API (excl. paused scanning) | 99.5 % MVP |
| NFR-REL-002 | No scan result loss: results durable before status `COMPLETE` | 0 lost |
| NFR-REL-003 | Worker crash recovery: job re-queued or marked `ERROR` within 2 min | 100 % |
| NFR-SEC-001 | Uploads untrusted: sandbox, no egress, resource limits | architecture §9 |
| NFR-SEC-002 | Encryption in transit (TLS 1.2+, prefer 1.3) and at rest (AES-256, per-tenant data keys) | all stores |
| NFR-SEC-003 | OWASP ASVS L2 as the web/API baseline `[RECOMMENDATION]` | verified pre-launch |
| NFR-SEC-004 | Dependency and image vulnerability scanning in CI; SBOM per release | blocking on Critical/High |
| NFR-PRV-001 | No customer artifact leaves the platform boundary by default (no LLM, no third-party) | enforced by egress policy + test |
| NFR-A11Y-001 | WCAG 2.2 AA for all UI and for HTML reports | audit pre-launch |
| NFR-I18N-001 | English first; strings externalised; Hindi `[OPEN]` | |
| NFR-MNT-001 | ≥ 80 % unit coverage on rule evaluators; 100 % of rules have fixtures | CI gate |
| NFR-OBS-001 | Structured logs + traces + metrics for every scan stage; alert on silent-degradation signals | architecture §7 |
| NFR-COMP-001 | Browser support: current + previous major of Chrome, Edge, Firefox, Safari | |

---

## 14. Requirement → design → test traceability (index)

| Requirement group | Design component | Test group |
|---|---|---|
| FR-UPL-* | Intake service (arch §3.3) | TST-UPL: valid, wrong-ext, zip-bomb, traversal, symlink, truncated, oversize, nested |
| FR-SCN-* | Orchestrator + job queue (arch §3.4) | TST-SCN: state machine, cancel, retry, canary-gate, timeout |
| FR-AND/IOS-* | Parsers + rule engine (arch §3.5–3.6) | One fixture per rule: positive / negative / edge (`rules.md` §B.6) |
| FR-PRV-* | Correlation service (arch §3.7) | TST-PRV: consistent / inconsistent / unclassified SDK / prompt-injected strings |
| FR-FND/REP-* | Findings store + report renderer | TST-REP: HTML = PDF = JSON counts; limitations block present |
| FR-AI-* | AI gateway (arch §3.8) | TST-AI: schema rejection, bogus citation, outage, injection |
| FR-AUTH/DAT-* | AuthZ middleware + RLS | TST-SEC: cross-tenant matrix; deletion receipts |
| PRQ-* | Health gate, canary runner | TST-ZSD: kill engine → scanning disabled; mock-in-prod build fails |

Full test case catalogue lives with fixtures in the repo (`tests/`), generated from the rule catalogue so every rule ID has at least one positive and one negative case.
