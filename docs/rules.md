# AppReady AI — rules.md

This file has two parts because "rules" means two things in this project:

- **Part A — Compliance Rule Catalogue:** the product's checks (what AppReady evaluates in an app).
- **Part B — Engineering Rules:** the non-negotiable rules for anyone (human or AI coding agent) building AppReady. Drop Part B into the repo root as the agent's standing instructions (e.g. reference it from `CLAUDE.md`).

Canonical enums (Check Result, Severity, Confidence, Rule type) live in `PRD.md` §3 — not redefined here.

---

# PART A — COMPLIANCE RULE CATALOGUE

## A.1 Rule schema (YAML, stored in the signed Rule Pack)

```yaml
id: RULE-AND-001
version: 1
title: Target API level meets Google Play requirement
type: MANDATORY_TECHNICAL            # MANDATORY_TECHNICAL | POLICY_GUIDANCE | RECOMMENDATION | MANUAL_CHECKLIST
platform: ANDROID                    # ANDROID | IOS | CROSS
category: BUILD                      # SECURITY | PRIVACY | POLICY | FUNCTIONALITY | METADATA | BUILD
status: ACTIVE                       # ACTIVE | DRAFT_BLOCKED | RETIRED  (DRAFT_BLOCKED rules never execute)
evaluator_id: android.target_sdk
detection: DETERMINISTIC             # DETERMINISTIC | HEURISTIC | DECLARATION_BASED | MANUAL
requires: [android.manifest, ctx.form_factor]   # evidence/inputs; absence => NOT_ASSESSED:INPUT_MISSING
applicability:
  stores: [GOOGLE_PLAY]
  artifact_types: [APK, AAB]
  conditions: "form factor determines threshold"
effective_from: 2026-08-31
effective_to: null
severity_default: HIGH
confidence_model: "DETERMINISTIC when targetSdkVersion is read directly; NOT_ASSESSED if absent"
sources:
  - url: https://developer.android.com/google/play/requirements/target-sdk
    section: "Requirements"
    retrieved_at: 2026-11-28
last_verified_at: 2026-11-28
verification_sla_days: 90
limitations: "Does not know about Play Console exceptions or approved extensions."
remediation:
  steps: ["Raise targetSdkVersion to 36 and re-test behaviour changes."]
  verify: ["Re-scan; confirm targetSdkVersion in the merged manifest."]
fixtures: { positive: fx/and/001_target35.apk, negative: fx/and/001_target36.apk, edge: [fx/and/001_wear35.apk] }
expected: { positive: FAILED, negative: PASSED, edge: [PASSED_with_formfactor_wear] }
owner: rules-team
changelog: ["1: initial"]
```

**Rule-authoring rules**
1. A rule without a primary source URL, `last_verified_at` and three fixtures is rejected by the pack builder.
2. Any statement of store policy in a rule must be traceable to the source section; no paraphrase from memory.
3. `[VERIFY]` items are `status: DRAFT_BLOCKED` until a person reads the primary source and records the date.
4. `effective_from` in the future ⇒ rule shows `NOT_ASSESSED: RULE_NOT_YET_EFFECTIVE` (informational preview), never FAILED.
5. Staleness: `now − last_verified_at > verification_sla_days` ⇒ findings carry `stale: true`, a banner is shown, and an alert fires.

## A.2 Evidence and confidence guidance
- `DETERMINISTIC`: the artifact states the value directly (manifest/plist/ELF header/signature).
- `HIGH`: multiple independent indicators agree.
- `MEDIUM`: single heuristic indicator or inferred mapping (e.g. SDK → data type).
- `LOW`: weak pattern (e.g. entropy-only secret).
- Never raise severity because confidence is low; keep both visible.

## A.3 Android rules (RULE-AND-*)

| ID | Title | Type · Detection | Evidence → logic | Default sev / conf | Source (`[VERIFY]` flagged) | Limitation | Positive / negative fixture |
|---|---|---|---|---|---|---|---|
| **001** | Target API meets Play requirement | MANDATORY · DET | `targetSdkVersion` vs threshold: ≥36 for phone/tablet new apps & updates from 2026-08-31; Wear OS/Auto ≥35; TV/XR ≥34. Also INFO if <35 (existing-app availability impact). Undeclared form factor and value <36 ⇒ `NOT_ASSESSED:INPUT_MISSING` | HIGH / DET | developer.android.com/google/play/requirements/target-sdk ✔ F-01 | No knowledge of Play extensions | t=35 phone → FAILED; t=36 → PASSED; t=35 wear → PASSED |
| **002** | 16 KB page-size compatibility | MANDATORY · DET | For each 64-bit `.so`: ELF `PT_LOAD` `p_align` ≥ 0x4000; uncompressed `.so` zip-aligned to 16 KB; applies when targetSdk ≥ 35. Effective date read from current Play help `[VERIFY F-05]` | HIGH / DET | developer.android.com/guide/practices/page-sizes (+ Play Console help) | Cannot test runtime behaviour on 16 KB devices | lib align 0x1000 → FAILED; 0x4000 → PASSED; no native libs → PASSED(no native code) |
| **003** | Cleartext traffic permitted | RECOMMENDATION · DET | `usesCleartextTraffic="true"` or NSC `cleartextTrafficPermitted` for base/domain | MEDIUM / DET | OWASP MASVS-NETWORK; Android NSC docs | Doesn't prove cleartext is used | flag true → FAILED; absent with target ≥28 → PASSED |
| **004** | Debuggable release build | MANDATORY · DET | `android:debuggable="true"` | CRITICAL / DET | Play Console upload check `[VERIFY wording]`; MASVS-RESILIENCE | — | debuggable → FAILED |
| **005** | Debug / test signing certificate | MANDATORY · DET | Signer subject matches Android debug cert (CN=Android Debug) | CRITICAL / DET | Android signing docs | AAB: Play App Signing may re-sign; AAB ⇒ `NOT_APPLICABLE` | debug-signed apk → FAILED |
| **006** | Backup enabled without rules | RECOMMENDATION · DET | `allowBackup` true/default and no `dataExtractionRules`/`fullBackupContent` | LOW / DET | Android backup docs; MASVS-STORAGE | App may hold no sensitive data | |
| **007** | Exported components lacking protection | RECOMMENDATION · HEUR | exported activity/service/receiver/provider with no permission; intent-filter-only exports weighed lower | MEDIUM / MEDIUM | MASVS-PLATFORM | Intent-filter semantic needs review | exported provider no perm → FAILED |
| **008** | Sensitive permission inventory | POLICY_GUIDANCE · DET (applicability manual) | Presence of: SMS/call-log, `MANAGE_EXTERNAL_STORAGE`, background location, `QUERY_ALL_PACKAGES`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`, restricted FGS types ⇒ "declaration form / justification may be required" | MEDIUM / DET (presence) | Google Play sensitive-permission policies `[VERIFY each]` | Presence ≠ policy violation; approvals are contextual | |
| **009** | Embedded secrets / key material | SECURITY · HEUR | Provider-specific patterns (high precision) + keystore/PEM/`.env` files in assets/res | HIGH–LOW / by pattern | MASVS-STORAGE/CRYPTO | Entropy-only hits = LOW | assets/prod.env → FAILED(HIGH) |
| **010** | Known-vulnerable bundled library | SECURITY · DET if versioned | Identify libs via `META-INF/*.version`, `pom.properties`, manifest metadata → OSV | by CVSS / DET if exact version else `NOT_ASSESSED:INSUFFICIENT_IDENTIFIERS` | osv.dev | Many libs repackaged/obfuscated | |
| **011** | Placeholder application ID | MANDATORY · DET | applicationId begins `com.example` etc. | HIGH / DET | Play package-name rules `[VERIFY]` | | |
| **012** | User-installed CA trusted in release | RECOMMENDATION · DET | NSC trust-anchors include `user` outside debug-overrides | MEDIUM / DET | Android NSC docs | | |
| **013** | App Links not verified | RECOMMENDATION · DET | `https` intent-filters with `BROWSABLE` lacking `autoVerify` | LOW / DET | Android App Links docs | Cannot fetch assetlinks.json state (would need egress) → noted | |
| **014** | SDK ↔ Data Safety consistency | POLICY_GUIDANCE · DECLARATION | SDK/permission evidence vs Data Safety answers via KB (see XPL-002) | MEDIUM / MEDIUM | Play Data Safety help (support.google.com/…/answer/10787469) | KB coverage limits | |
| **015** | AAB structural validity | MANDATORY · DET | Bundle config present, base module valid, module manifests parse | HIGH / DET | bundletool docs | | truncated aab → ERROR/`upload.malformed` |

## A.4 iOS rules (RULE-IOS-*)

| ID | Title | Type · Detection | Evidence → logic | Sev / conf | Source | Limitation | Fixtures |
|---|---|---|---|---|---|---|---|
| **001** | Built with required SDK | MANDATORY · DET | `DTSDKName`/`DTPlatformVersion`/`DTXcode` in Info.plist ⇒ iOS 26 SDK / Xcode 26+ (since 2026-04-28) | HIGH / DET | developer.apple.com/news/upcoming-requirements/?id=04282026a ✔ F-02 | Apple's enforcement mode observed as warning-then-block `[VERIFY]` | SDK 18.x → FAILED; 26.x → PASSED |
| **002** | Privacy manifest present & valid | MANDATORY · DET | App-level `PrivacyInfo.xcprivacy`: plist parses; top-level keys `NSPrivacyTracking`, `NSPrivacyTrackingDomains`, `NSPrivacyCollectedDataTypes`, `NSPrivacyAccessedAPITypes` types/values valid; unknown keys flagged | HIGH / DET | developer.apple.com/documentation/bundleresources/privacy-manifest-files | Key list to be re-read at implementation | missing → FAILED; malformed → FAILED |
| **003** | Required-reason API usage declared | MANDATORY · HEUR | Imported symbols/strings → 5 categories (file timestamp, system boot time, disk space, active keyboards, UserDefaults) vs `NSPrivacyAccessedAPITypes` reasons | HIGH / MEDIUM | Apple "Describing use of required reason API" (`[VERIFY list & reason codes]`) | Misses dynamic/Swift-mangled usage; cannot judge reason validity; encrypted binary ⇒ `NOT_ASSESSED` | symbol `stat` w/o declaration → FAILED |
| **004** | Listed third-party SDK has manifest & signature | MANDATORY · DET | Embedded frameworks matched to **Apple's published list** (ingest from Apple, `[VERIFY]` count/content); require nested manifest; check code signature present | HIGH / DET | developer.apple.com/support/third-party-SDK-requirements/ | List must be refreshed; secondary-source count (86) unverified | |
| **005** | Missing purpose strings | MANDATORY · HEUR | Linked frameworks/symbols for protected resources (location, camera, mic, contacts, photos, Bluetooth, tracking…) vs `NS*UsageDescription` keys | HIGH / MEDIUM | Apple Info.plist keys docs; ITMS-90683-class messages `[VERIFY]` | Linked ≠ used | CLLocationManager w/o key → FAILED |
| **006** | Purpose string quality | POLICY_GUIDANCE · HEUR | Empty, placeholder ("TODO", "test", "lorem"), or <10 chars | MEDIUM / HIGH | App Review Guidelines §5.1.1 `[VERIFY section]` | Cannot judge meaning | |
| **007** | App Transport Security weakened | RECOMMENDATION · DET | `NSAllowsArbitraryLoads=true`, broad exception domains | MEDIUM / DET | Apple ATS docs; MASVS-NETWORK | May be justified (declared in review notes) | |
| **008** | Wrong distribution signing | MANDATORY · DET | Profile type: `get-task-allow=true` / `ProvisionedDevices` (dev/ad-hoc) / `ProvisionsAllDevices` (enterprise) vs intended App Store distribution | CRITICAL / DET | Apple provisioning docs | If user states ad-hoc/TestFlight intent ⇒ `NOT_APPLICABLE` | dev-signed → FAILED |
| **009** | Minimum OS (deployment target) | MANDATORY · DET | `MinimumOSVersion` vs requirement | — | **F-03 unverified** | — | **`status: DRAFT_BLOCKED`** until primary page read |
| **010** | Binary hardening indicators | RECOMMENDATION · DET | PIE, stack canary, ARC, bitcode n/a; via Mach-O flags | LOW / DET | MASVS-CODE | Swift/Flutter differences | |
| **011** | Embedded secrets | SECURITY · HEUR | Same engine as AND-009 over bundle files and strings | HIGH–LOW | MASVS-STORAGE | | |
| **012** | Known-vulnerable component | SECURITY · DET if versioned | Framework `Info.plist` version → ecosystem mapping → OSV | by CVSS | osv.dev | Low identifier coverage ⇒ frequent `INSUFFICIENT_IDENTIFIERS` | |
| **013** | Export-compliance key present | RECOMMENDATION · DET | `ITSAppUsesNonExemptEncryption` present | LOW / DET | Apple export-compliance docs `[VERIFY]` | Legal answer is the developer's | |
| **014** | Bundle metadata sanity | MANDATORY · DET | Valid `CFBundleShortVersionString`/`CFBundleVersion` format; non-placeholder bundle ID | HIGH / DET | Apple Info.plist docs | | |
| **015** | Source/Xcode-dependent validation | MANUAL_CHECKLIST | Archive validation, signing identities, simulator-only slices, build settings | INFO | — | Always `NOT_ASSESSED: REQUIRES_MACOS_TOOLCHAIN` in MVP | |

## A.5 Cross-platform rules (RULE-XPL-*)

| ID | Title | Type · Detection | Logic | Sev / conf | Notes |
|---|---|---|---|---|---|
| **001** | Privacy policy URL valid | MANDATORY · DECLARATION | Provided, HTTPS, reachable (SSRF-safe), not placeholder, non-trivial length | HIGH / DET | Required by both stores `[VERIFY field requirements]`; content not legally assessed |
| **002** | Declarations vs SDK/permission evidence | POLICY_GUIDANCE · DECLARATION | KB: SDK → *potential* data types/purposes; compare with questionnaire/Data Safety/Apple answers ⇒ Consistent / Verification requested / Potential inconsistency | MEDIUM / MEDIUM | Wording rule FR-PRV-005 |
| **003** | Listing completeness & limits | MANDATORY · DET | Required fields present; length limits from pack (e.g. title/subtitle/description/keywords) | MEDIUM / DET | Limits are data in the pack, `[VERIFY]` at implementation; they change |
| **004** | Placeholder text in listing | RECOMMENDATION · DET | lorem/TODO/test/sample | MEDIUM / HIGH | |
| **005** | Review access instructions | MANUAL_CHECKLIST | If app has login ⇒ demo credentials + steps provided | HIGH / user-confirmed | Apple App Review & Play app-access requirements `[VERIFY]` |
| **006** | Ads/tracking SDK vs "no ads/tracking" answer | POLICY_GUIDANCE · DECLARATION | Ad/analytics SDK present while answer says none | MEDIUM / MEDIUM | |
| **007** | Account deletion path | MANUAL_CHECKLIST | If account creation = yes ⇒ confirm in-app deletion + (Play) deletion URL | HIGH / user-confirmed | Both stores have account-deletion requirements `[VERIFY]` |
| **008** | Cross-platform declaration parity | RECOMMENDATION · DECLARATION | Same SDK on both platforms but differing declared purposes | LOW / MEDIUM | |
| **009** | Release regression | RECOMMENDATION · DET | New critical/high vs previous build | INFO | Powers FR-HST-002 |

## A.6 Rule-pack release process
Source monitoring (weekly review of the listed sources; Apple "Upcoming Requirements" and Play "Target API level" are watched weekly) → draft rule/update → fixtures updated → CI regression (every rule × fixtures, canary suite) → review by a second person → sign pack → staged rollout → release notes shown to users ("rule X changed") → rollback path (previous signed pack). **Old cached policy is never treated as current.**

---

# PART B — ENGINEERING RULES (mandatory for humans and AI coding agents)

## B.1 Agent operating rules
1. **Read first:** `memory.md`, then the relevant section of `PRD.md`/`FRD.md`/`architecture.md`. Do not invent requirements; cite IDs in commits and PRs.
2. **No silent assumption.** If a fact is marked `[VERIFY]` or `[OPEN]`, stop and ask or implement behind `DRAFT_BLOCKED`; do not guess.
3. **One concern per change;** small PRs; every PR links FR/NFR/RULE IDs.
4. **Update docs with code:** requirement change ⇒ edit the doc in the same PR; new decision ⇒ add `DEC-nnn` to `decision.md`; state change ⇒ update `memory.md`.
5. Never fabricate policy text, URLs, library versions, CVEs, or test results. If you cannot verify, say so.
6. Prefer deletion over dead code; no commented-out code.

## B.2 Zero-fallback rules (non-negotiable)
- **NF-1** No mock/stub/fake/demo/sample-data/noop engine or adapter in production code paths. Test doubles only under `tests/`.
- **NF-2** No `except:`/`except Exception:` that swallows; every caught exception is either re-raised, converted to a typed `ERROR` Check Result, or logged **and** surfaced.
- **NF-3** No default value for "result". `PASSED` is only produced by an evaluator that *positively verified* its condition.
- **NF-4** No "best-effort" parsing: unsupported ⇒ explicit `NOT_ASSESSED`/rejection.
- **NF-5** Configuration has no silent defaults for correctness-critical settings (engine mode, rule pack, storage, DB). Missing ⇒ process refuses to start.
- **NF-6** No caching of rule/policy data beyond the pinned pack; no "last known good" results served as current.
- **NF-7** Dependency down ⇒ fail closed (scanning paused) or fail visible ("unavailable"); never swap in a different implementation.
- **NF-8** Frontend: no hardcoded sample data, no placeholder "lorem" content, no optimistic success UI for backend work that hasn't completed; every async surface has loading, empty, error and degraded states (Design.md §7).
- **NF-9** Feature flags can hide features, not change engines.

## B.3 Coding standards
**Python (backend/workers):** 3.12; type hints everywhere; `mypy --strict`; `ruff` (lint+format); Pydantic v2 models at all boundaries; no global mutable state; `async` only in API layer; structured logging; no `print`. Evaluators are pure functions `(Evidence, Declarations, Context) -> CheckOutcome`.
**TypeScript (web):** `strict`; no `any`; ESLint + Prettier; generated API client (never hand-written fetch to API paths); React Server Components for data pages; accessibility lint (`jsx-a11y`).
**SQL:** migrations only via Alembic; every tenant table has `org_id` + RLS policy in the same migration; no raw string-built SQL.
**Naming:** IDs as in PRD; enums exactly as PRD §3 (no synonyms, e.g. never "warn" for MEDIUM).

## B.4 Security rules
- Treat all file contents and URLs as hostile. Parsers run only in sandboxed workers.
- Workers have **no network**. External calls only from the API through dedicated clients.
- Secrets only from the secret manager; never in repo, logs, test fixtures (use clearly fake patterns in fixtures marked `FIXTURE_ONLY`).
- Evidence containing secrets is masked **at write time**.
- AI gateway receives allow-listed fields only (FR-AI-001); no raw artifact data.
- Every new endpoint: authz check + RLS + audit event + rate limit + contract test.
- Dependencies: pinned, lockfiles committed, licence recorded in `THIRD_PARTY.md`; **GPL/AGPL additions require a DEC entry and counsel approval.**

## B.5 Testing rules (Definition of "working")
| Level | Requirement |
|---|---|
| Unit | Every evaluator and parser; ≥ 80 % coverage on evaluators (NFR-MNT-001) |
| Rule fixtures | **Every rule has positive, negative, and edge fixtures**; pack build fails otherwise |
| Contract | OpenAPI ↔ server ↔ generated client; breaking change fails CI |
| Integration | Real Postgres, real object store, real sandbox, real engines (containers) |
| **Canary** | Suite per platform with exact expected results + negative control (arch §7.3) |
| **E2E (Playwright)** | Real stack, real upload of fixture APK/AAB/IPA → scan → findings → report export → compare; runs on every merge to main |
| Security | Cross-tenant matrix, SSRF corpus, zip-bomb/traversal/symlink, prompt-injection fixtures, log-scrub |
| Chaos | Kill DB/queue/storage/engine/worker mid-scan ⇒ paused/ERROR/FAILED, never silent partial `COMPLETE` |
| Zero-fallback | CI test scans repo and production image for forbidden modules and bare-except patterns (NF-1,2) |
| Equivalence | HTML/PDF/JSON report counts identical (FR-REP-006) |
| A11y | axe on all pages; keyboard-only E2E for the upload→report path |
| Visual | Snapshot tests for report and findings states (incl. NOT_ASSESSED, ERROR, stale) |

**Release gate (all must be green):** unit · fixtures · contract · integration · canary · E2E · security · chaos · zero-fallback · a11y · SBOM+vuln gate · migration dry-run · rollback rehearsal.

## B.6 Fixture strategy
- Build fixtures from small open-source or self-authored apps; check in hashes and build recipes, not opaque blobs only.
- One fixture per (rule × outcome); synthetic malformed/adversarial fixtures (zip bomb, truncated, traversal, symlink loop, giant manifest, encrypted IPA binary, polyglot).
- Fixture lineage recorded (who/when/how built); regenerate when a rule version changes.

## B.7 Git & delivery
Trunk-based with short branches; Conventional Commits `feat(FR-SCN-002): …`; protected `main`; CODEOWNERS for `rules/`, `migrations/`, `sandbox/`; two reviewers for rule or security changes; signed commits and images.

## B.8 Copy / language linter (CI)
Reject user-facing strings containing: "guarantee", "will be rejected", "will be approved", "compliant" (as a verdict), "you are collecting", "violates", "% chance". Require the limitations block in every report template. Allowed verbs: "detected", "found no issue under this check", "verify", "not assessed".

## B.9 Precision tracking
- **False-positive definition (to fix before measuring):** a finding the user marks `FALSE_POSITIVE` *with reason*, confirmed by a maintainer review as incorrect under the rule's stated conditions. Findings marked "accepted risk" or "not applicable to us" are **not** false positives.
- Report per rule: findings, confirmed FP, FP rate, NOT_ASSESSED ratio, mean time to fix. A rule exceeding its FP budget (default 15 %) is demoted (confidence lowered or `RECOMMENDATION`) or disabled by the rules team.
- **Coverage metric** (SDK inventory): identified-with-version / detected, tracked per ecosystem.

## B.10 Definition of Done (any change)
Code + tests + docs updated + FR/RULE IDs referenced + zero-fallback checks pass + no new `TODO` without an issue + observability added (log/metric) + accessibility checked (UI) + `memory.md` updated if state changed.
