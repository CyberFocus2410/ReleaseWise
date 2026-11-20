# AppReady AI — Product Requirements Document (PRD)

| Field | Value |
|---|---|
| Version | 1.0 (draft for approval) |
| Date | 2026-11-28 |
| Source | *AppReady AI Product Concept & Discovery Brief v1.0* (the two uploaded copies are byte-identical) |
| Status | Draft. Not validated by customers. Not an implementation approval. |
| Companion docs | `FRD.md` · `Design.md` · `architecture.md` · `rules.md` · `memory.md` · `decision.md` |

**Canonical-source rule.** This PRD is the single source of truth for: glossary, enums (§3), capability matrix (§8), goals/non-goals, and release phases. Other documents reference these and must not redefine them.

**Labelling convention** (used in every document):
`[FACT]` verified against a primary source, with date · `[ASSUMPTION]` unvalidated · `[RECOMMENDATION]` my proposal · `[OPEN]` needs a decision · `[VERIFY]` must be re-checked at the primary source before it is implemented.

---

## 1. Critical product assessment

**What is compelling**
- Developers really do juggle separate tools for Android and iOS release checks. A single evidence-backed report with release-to-release comparison is a coherent workflow. `[ASSUMPTION]` until interviews confirm it.
- Store requirements are effective-dated and change often. Evidence: Google Play moved to API 36 on 2026-08-31 `[FACT]`, Apple required the iOS 26 SDK from 2026-04-28 `[FACT]`, and the 16 KB page-size deadline appears with *different dates in different sources* (§6, `[VERIFY]`). A maintained, versioned rulebook is genuinely useful and hard to keep current.

**What is commoditised (do not compete here)**
- Generic static scanning (MobSF and commercial AppSec tools), official validators (Xcode, App Store Connect, Play Console, Android Studio lint), and "AI chatbot says you may be rejected".

**What is technically hard**
- Honest iOS coverage without macOS/Xcode and signing material; low false-positive rates on heuristic rules; mapping SDK → data-practice evidence conservatively; safe handling of hostile, proprietary binaries; keeping rules current.

**Recommended wedge `[RECOMMENDATION]`, to be validated in Phase 0**
1. **Effective-dated, source-linked rulebook** across both stores (trust differentiator).
2. **Disclosure-consistency checks** (SDKs + permissions + manifests vs developer declarations), phrased as verification requests, never accusations.
3. **Release history and cross-platform view** for agencies.
4. **Radical transparency**: every report shows what ran, what passed, and what was *not assessed*.

**Honest limits.** AppReady cannot guarantee approval, replicate store reviewers, or prove runtime behaviour from a binary. This is stated in-product (§9, FR-REP-005).

---

## 2. Product definition

**One-liner.** An independent Android and iOS release-readiness platform combining package analysis, security and privacy checks, store-requirement validation and evidence-backed remediation in one workflow.

**Promise.** *Identify technical, security, privacy and publishing-readiness risks before you submit.*

### 2.1 Non-goals (v1)
- Official store review, approval prediction, "rejection probability", or any approval score.
- Legal interpretation of privacy law; legal advice.
- Runtime/dynamic analysis, device farms, UI exploration (Phase 3).
- Auto-fixing code; direct submission to stores; CI/CD apps (Phase 2+).
- Enterprise SSO/SCIM, custom retention, client portal and billing for agencies (Phase 2+ unless pilots prove otherwise).

### 2.2 Product principles
1. **Evidence or silence.** No finding without traceable evidence. LLMs never create findings (DEC-014).
2. **No silent degradation.** Nothing may fall back to a lesser mode without telling the user (§9, DEC-002).
3. **Severity ≠ confidence.** Always separate (DEC-004).
4. **"Passed" is narrow.** It means *that check found nothing under its stated conditions*.
5. **Hostile input.** Every upload is untrusted (architecture §9).
6. **Dated truth.** Every rule carries source, effective date and last-verified date.

---

## 3. Glossary and canonical enums

| Term | Definition |
|---|---|
| Project | One product (app) that may have Android and/or iOS builds. |
| Build | One uploaded artifact (APK, AAB or IPA) with hash and version. |
| Scan | One execution of the check set against a Build plus supplied context. |
| Check | One evaluation of one Rule within a Scan. Always ends in exactly one **Check Result**. |
| Rule | Versioned, source-linked definition of a check (`rules.md` Part A). |
| Rule Pack | Signed, versioned bundle of Rules released together. |
| Finding | A Check that returned `FAILED` (or a `NEEDS_REVIEW` verification request), with evidence. |
| Declaration | Developer-supplied context: questionnaire, privacy policy, Data Safety answers, listing metadata. |
| Engine | A tool that produces raw evidence (own parsers, MobSF, OSV lookup, etc.). |

**Check Result** (exactly one per check, never defaulted):
`PASSED` · `FAILED` · `NOT_ASSESSED` (+ reason code) · `NOT_APPLICABLE` (+ condition) · `ERROR` (+ error code)

**Scan Status:** `QUEUED` → `VALIDATING` → `RUNNING` → `COMPLETE` | `COMPLETE_WITH_GAPS` | `FAILED` | `CANCELLED`
(`COMPLETE_WITH_GAPS` = at least one applicable check was `NOT_ASSESSED` or `ERROR`. Shown prominently, never rendered as plain "complete".)

**Severity:** `CRITICAL` · `HIGH` · `MEDIUM` · `LOW` · `INFO`
**Confidence:** `DETERMINISTIC` (direct, unambiguous artifact evidence) · `HIGH` · `MEDIUM` · `LOW`
**Evidence type:** `STATIC` · `DYNAMIC` (Phase 3) · `DECLARATION` · `METADATA` · `MANUAL` · `EXTERNAL_TOOL`
**Finding status:** `OPEN` · `ACCEPTED_RISK` · `FIXED` · `FALSE_POSITIVE` · `NEEDS_REVIEW`
**Rule type:** `MANDATORY_TECHNICAL` · `POLICY_GUIDANCE` · `RECOMMENDATION` · `MANUAL_CHECKLIST`

---

## 4. Users and jobs-to-be-done

| ID | Persona | Job | Value | Validate (Phase 0) |
|---|---|---|---|---|
| U-1 | Independent developer | Submit without missing avoidable requirements | Clear affordable report | How often do they publish? Current tools? |
| U-2 | Cross-platform developer (Flutter/RN) | Validate Android and iOS builds consistently | One workflow, comparable findings | Do they own both pipelines? |
| U-3 | Small mobile agency | Validate many client releases | Multi-project history, shareable reports | Builds/month? Who pays? |
| U-4 | Startup eng/QA/security | Reduce release risk, repeatability | Release gates, collaboration | Which function owns the problem? |

**Beachhead hypothesis `[ASSUMPTION]`:** U-3 and U-2 (repeat releases → recurring value). Interview all personas; exclude none.

### 4.1 Problem → requirement traceability (root)
| Problem hypothesis (brief §4.2) | Goals | Primary requirements |
|---|---|---|
| H-1 Unclear which pre-submission checks remain | G-1, G-4 | FR-SCN-*, FR-REP-001..003 |
| H-2 Gap between app behaviour and declarations | G-2 | FR-PRV-*, rules XPL-002/006 |
| H-3 Fragmented tools by platform/purpose | G-1 | FR-PRJ-*, FR-REP-* |
| H-4 Agencies need repeatable multi-app reports | G-3 | FR-HST-*, FR-TEAM-* |
| H-5 Willingness to pay for actionable findings + history | G-3 | FR-HST-*, §12 |
| H-6 Concern about uploading unreleased builds | G-5 | NFR-SEC-*, FR-DAT-* |

---

## 5. Goals and success metrics

| ID | Goal | Metric | Target (provisional `[ASSUMPTION]`) |
|---|---|---|---|
| G-1 | Useful report fast | P50 upload → first report (Android / iOS) | ≤ 10 min / ≤ 15 min for ≤ 200 MB build |
| G-2 | Trustworthy findings | False-positive rate per rule, defined in `rules.md` §B.9 | < 15 % on the defined set (brief §15) |
| G-3 | Repeat value | Accounts with ≥ 2 releases scanned in 30 days; paid conversion | Measured in pilots, no target invented |
| G-4 | Honest coverage | % of scans where every skipped check has a visible reason | **100 %** (hard requirement) |
| G-5 | Operational trust | Silent-degradation incidents | **0** (any occurrence is a Sev-1) |
| G-6 | Reliability | Scan failure rate (`FAILED`/total) | < 2 % after stabilisation, each with surfaced cause |

---

## 6. Verified platform facts (as of 2026-11-28)

| ID | Fact | Source | Notes |
|---|---|---|---|
| F-01 `[FACT]` | New apps and updates must target **Android 16 (API 36)** from **2026-08-31**. Wear OS and Android Automotive OS: API 35. TV and XR: API 34. | support.google.com/googleplay/android-developer/answer/11926878 · developer.android.com/google/play/requirements/target-sdk | Existing apps must target ≥ API 35 to remain available to new users on newer OS versions. A "one-time extension to 1 Nov" is mentioned only in a *secondary* source → `[VERIFY]`. |
| F-02 `[FACT]` | Uploads to App Store Connect must be built with **Xcode 26+ / iOS 26 SDK** (iOS, iPadOS, tvOS, visionOS, watchOS) since **2026-04-28**. | developer.apple.com/news/upcoming-requirements/?id=04282026a · developer.apple.com/app-store/submitting | A developer-forum report says uploads were initially accepted with a *warning*. Treat enforcement behaviour as uncertain → finding confidence stays `DETERMINISTIC` for the SDK value, severity `HIGH`. |
| F-03 `[VERIFY]` | Apple's Upcoming Requirements page snippet: apps "must target iOS 13 or later" ("since 2026-09-09"). | developer.apple.com/news/upcoming-requirements/?id=3d8a9yyh | Snippet is thin/duplicated. **Do not enable RULE-IOS-009 until the full page is read.** |
| F-04 `[FACT]` | Privacy manifest: approved reasons required for listed "required reason" APIs since 2024-05-01; commonly-used third-party SDKs need a manifest and, as binary dependencies, valid signatures. | developer.apple.com/news/?id=3d8a9yyh · developer.apple.com/news/?id=pvszzano | The rejection codes ITMS-91053/54/55/56/61 and the "86 SDK" list size come from a *third-party tool's* README → `[VERIFY]` against Apple's own SDK list before ingesting. |
| F-05 `[VERIFY]` **conflict** | 16 KB page size: Android docs say all apps targeting Android 15+ must support 16 KB pages on 64-bit devices, and a Play Console banner states updates will be blocked **from 2027-02-01**. Secondary sources cite 2025-11-01, extendable to 2026-05-31. | developer.android.com/guide/practices/page-sizes | The official docs and the secondary sources disagree. RULE-AND-002 ships with the *effective date field populated from the current Play Console help page at implementation time*. |
| F-06 `[FACT]` | MobSF is **GPL-3.0**, supports APK/XAPK/IPA/APPX/source ZIP, REST API. Reported latest release v4.5.1 (2026-07-06, from an aggregator → `[VERIFY]`). | github.com/MobSF/Mobile-Security-Framework-MobSF | Hosted-service obligations are unresolved → DEC-009, SPIKE-LIC. mobsfscan is LGPL-3.0 and source-only. |

The F-05 conflict is a live example of why rules carry `effective_from` and `last_verified_at` and why a stale rule is displayed as stale.

---

## 7. Core user journey

1. Create project → 2. Choose platform(s) → 3. Upload build(s) → 4. Provide context (questionnaire, privacy policy URL, Data Safety / privacy declarations, listing metadata) → 5. Scan runs; each check ends in a Check Result → 6. Review findings by platform/category/severity/confidence/evidence → 7. Read remediation and retest guidance → 8. Export report → 9. Rescan a later build and see new / resolved / persistent findings.

Detailed behaviour: `FRD.md`. Screens: `Design.md`.

---

## 8. Scope and platform capability matrix (canonical)

Legend: **✔ MVP** · ◐ partial/heuristic in MVP · ☐ Phase 2 · ◇ Phase 3 · **✖ not possible without extra inputs/tooling** (reported as `NOT_ASSESSED`, never as passed).

| Capability | Android APK | Android AAB | iOS IPA | Notes |
|---|---|---|---|---|
| Intake validation (magic bytes, structure, limits, hash) | ✔ | ✔ | ✔ | FR-UPL-* |
| Metadata extraction | ✔ | ✔ | ✔ | AAB via bundletool-class tooling |
| Target API / build SDK check | ✔ | ✔ | ✔ | RULE-AND-001 / IOS-001 |
| Permissions / usage strings / entitlements | ✔ | ✔ | ✔ | |
| Exported components, deep links | ✔ | ✔ | ◐ (URL schemes) | |
| Network config (cleartext / ATS) | ✔ | ✔ | ✔ | |
| Signing / profile type | ✔ | ◐ (Play App Signing) | ◐ (profile + code-signature structure) | |
| Native-lib 16 KB alignment | ✔ | ✔ | n/a | RULE-AND-002 |
| Privacy manifest structure | n/a | n/a | ✔ | RULE-IOS-002 |
| Required-reason API usage vs declaration | n/a | n/a | ◐ symbol-level, false negatives possible | RULE-IOS-003 |
| SDK / framework inventory | ✔ | ✔ | ✔ | Coverage measured per `rules.md` §B.9 |
| Known-vulnerable components (OSV) | ◐ | ◐ | ◐ low identifier coverage | Not assessed when no reliable version evidence |
| Hardcoded secrets | ◐ | ◐ | ◐ | Heuristic |
| Static security analysis engine(s) | ✔ | ✔ | ◐ Linux limits `[VERIFY]` SPIKE-01 | |
| Disclosure consistency | ◐ | ◐ | ◐ | Verification requests only |
| Store listing checklist (manual input) | ✔ | ✔ | ✔ | |
| Xcode-native validation / altool-class checks | n/a | n/a | ☐ requires macOS workers | `NOT_ASSESSED: REQUIRES_MACOS_TOOLCHAIN` |
| Source-code analysis | ☐ | ☐ | ☐ | `NOT_ASSESSED: REQUIRES_SOURCE` |
| Runtime network/data-flow observation | ◇ | ◇ | ◇ | `NOT_ASSESSED: REQUIRES_DYNAMIC` |
| Release comparison | ✔ | ✔ | ✔ | |
| Webhooks / CI | ☐ | ☐ | ☐ | |

---

## 9. Zero-silent-degradation requirements (headline requirement set)

> "Nothing broken, nothing running in fallback mode." This cannot be promised literally. Software fails. What *can* be required is that **failure is never hidden and never substituted with fake results.**

| ID | Requirement |
|---|---|
| PRQ-001 | No mock, stub, sample-data or "demo" engine may exist in a production artifact. CI fails the build if one is present. |
| PRQ-002 | If a correctness-critical component (engine, rule pack, storage, DB, queue) is unhealthy, scanning is **disabled** with a visible banner. It does not run in reduced mode. |
| PRQ-003 | Every check ends in a Check Result. The default is never `PASSED`. A crashed or timed-out check is `ERROR`. |
| PRQ-004 | A scan with any `NOT_ASSESSED` or `ERROR` among applicable checks is `COMPLETE_WITH_GAPS` and says so on the dashboard, in the report header and in exports. |
| PRQ-005 | Engines are proven by **canary scans** (known fixtures with known expected findings) at deploy, startup and hourly. A failed canary disables that engine/platform. |
| PRQ-006 | A stale rule (past its verification SLA) is labelled stale in findings and reports. |
| PRQ-007 | Non-correctness features (AI explanation, notifications) may be unavailable, but the UI shows "unavailable" explicitly. Substituting a fabricated explanation is forbidden. |
| PRQ-008 | Every report records engine versions, rule pack version, and canary status at scan time. |

Implementation: `architecture.md` §7. Tests: `rules.md` Part B §B.5.

---

## 10. Release phases

Team size and durations are `[ASSUMPTION]` and must be re-estimated after Phase 0.

| Phase | Goal | Exit criteria |
|---|---|---|
| **0 — Validation & spikes** (≈ 4–6 wks) | Prove the problem and the technical bets | ≥ 15 interviews; 8–10 real-build audits; SPIKE-01 (iOS on Linux), SPIKE-02 (AAB/IPA parser accuracy), SPIKE-LIC (GPL/MobSF legal view), SPIKE-03 (SDK knowledge base coverage); F-03/F-05 resolved; go/no-go recorded in `decision.md` |
| **1 — MVP** | Both platforms, static-first, full transparency model | All MVP FRs pass acceptance; canary + E2E suite green with no mocks; false-positive rate measured per rule; 5 pilot users onboarded |
| **2 — Teams & depth** | Agency workflows, macOS worker, source ZIP/xcarchive, webhooks, CI | ≥ 1 agency on multiple client projects over 30–60 days |
| **3 — Dynamic & private deploy** | Runtime evidence, self-hosted option | Dynamic checks flagged `DYNAMIC` with measured precision |

**MVP boundary (in):** FR-PRJ, FR-UPL, FR-SCN, FR-AND, FR-IOS, FR-PRV (conservative), FR-LST (manual input), FR-FND, FR-REP (HTML + PDF + JSON), FR-HST (basic compare), FR-AI (explanation only), FR-AUTH, FR-DAT, FR-OPS (health/canary/audit).
**MVP boundary (out):** see §2.1 non-goals.

---

## 11. Validation plan (summary; not invented evidence)

Four staged experiments from brief §15: (1) 15–20 customer interviews, (2) 8–10 real-build audits with measured false positives, (3) concierge/paid pilot with 5 customers, (4) 30–60-day repeat-use observation. Thresholds in the brief are *proposed research thresholds*, not benchmarks.

**Interview guide (core questions).** Walk me through your last release to each store. Where did it slip or get rejected? What do you run today? What did you wish someone had checked? What stops you uploading a pre-release build to a hosted tool? Who pays for release tooling? What did you pay last time you bought something similar? (Do not pitch first.)

---

## 12. Business model (hypotheses only)
Free tier · pay-per-audit · professional subscription · agency subscription · private/self-hosted. Brief's example prices (≈ INR 999 one-off, ≈ INR 2,999/month agency) are **test hypotheses, not benchmarks** (DEC-022 `[OPEN]`).

---

## 13. Risks (condensed from brief §16, with owners in `decision.md`)
False positives · false negatives · policy drift · competitor overlap · limited binary visibility · iOS infra constraints · sensitive IP · compute cost · AI hallucination · **GPL obligations if MobSF is mishandled** · name/trademark conflict. Each has a mitigation mapped to an FR/NFR in `FRD.md` §12.

---

## 14. Claims still requiring verification or validation
1. F-03, F-05 and the "one-time extension" in F-01 (primary-source read).
2. Apple's own commonly-used-SDK list (count and contents).
3. MobSF v4.5.1 details and Linux IPA capability.
4. GPL-3.0 position for a hosted service (counsel).
5. Library licences for every adopted parser (SPIKE-LIC).
6. Trademark/domain availability for "AppReady AI".
7. Every customer-pain hypothesis in §4.1.
8. All numeric targets marked `[ASSUMPTION]`.
