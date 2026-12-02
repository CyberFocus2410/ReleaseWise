# AppReady AI — memory.md (Persistent Project Context)

> **Purpose:** the first file a new engineer or AI coding agent reads. It holds *current state*, verified facts, vocabulary and conventions. It does not replace the specs. When this file conflicts with a spec, the spec (and `decision.md`) wins, then fix this file.
> **Update protocol:** update at the end of every working session or PR that changes state. Keep entries dated. Never delete history; strike through and add the correction.

Last updated: **2026-11-29** · Phase: **M0–M14 core modules & unit/security/zero-fallback gates verified; Docker/Playwright/chaos/integration gates NOT RUN (Docker daemon unavailable)**

---

## 1. What this project is (30 seconds)
AppReady AI is an independent Android + iOS release-readiness platform: upload APK/AAB/IPA → deterministic security, privacy and store-requirement checks → evidence-backed report with severity *and* confidence, clear "not assessed" gaps, and release-to-release comparison. It is **not** an official store review and **never** claims approval, compliance or a rejection probability.

## 2. Non-negotiables (memorise)
1. No fallback modes, no mocks in production, no silent degradation (DEC-002, rules B.2).
2. Every check ends in exactly one of `PASSED | FAILED | NOT_ASSESSED | NOT_APPLICABLE | ERROR`. Never default to PASSED.
3. Severity ≠ confidence.
4. LLMs explain; they never create findings or change severity/status (DEC-014).
5. Uploads are hostile; workers have no network.
6. Rules are signed, versioned, sourced, dated data. `[VERIFY]` rules stay `DRAFT_BLOCKED`.
7. Don't invent facts: policies, versions, CVEs, prices, customers, metrics.

## 3. Document map
| File | Read it for |
|---|---|
| `PRD.md` | Why/what; glossary, enums, capability matrix, phases, PRQ-* |
| `FRD.md` | Exact behaviour, acceptance criteria, NFRs |
| `architecture.md` | Components, data model, API, reliability design, threat model |
| `rules.md` | Part A rule catalogue · Part B engineering rules |
| `Design.md` | UX, screens, design system, copy rules |
| `decision.md` | Why we chose things; open decisions |

## 4. Current status
| Area | State |
|---|---|
| Customer validation | **Not started.** No interviews, no pilots. No evidence of demand yet. |
| Spikes | SPIKE-01 (iOS on Linux), 02 (parser accuracy), 03 (SDK KB), 04 (sandbox), LIC — **not started** |
| Repo / code | **M0 complete** (`docs/` layout, `pyproject.toml`, `Makefile`, `THIRD_PARTY.md`, `scan_forbidden.py`, `copy_linter.py`, `apps/web` lint/typecheck) |
| Rule pack | Catalogue drafted in `rules.md` Part A; **no fixtures yet**; several rules `[VERIFY]` |
| Open decisions | DEC-018 (auth), 022 (pricing), 023 (region), 024 (name) + legal on MobSF |

### Suggested first build order (after Phase 0 go decision)
1. Repo skeleton, CI, zero-fallback checks, OpenAPI contract tooling.
2. DB schema + RLS + audit + constraints (arch §5.2).
3. Auth + orgs + projects.
4. Upload + intake worker + sandbox + hostile fixtures.
5. Rule engine + pack builder/signing + canary runner + readiness gate (**before** any real rule — so "no fallback" is built in, not retrofitted).
6. Android rules (001, 002, 003, 004, 005 first — fully deterministic), then iOS (001, 002, 008, 007).
7. Findings, report renderer, exports, compare.
8. Declarations + XPL rules; SDK KB; privacy correlation.
9. AI gateway (last, opt-in, validated).
10. Hardening: chaos tests, threat-model tests, a11y audit, pilot.

## 5. Verified facts (as of 2026-11-28)
| ID | Fact | Source | State |
|---|---|---|---|
| F-01 | Play: new apps & updates must target API 36 from 2026-08-31 (Wear/Auto 35; TV/XR 34); existing apps ≥ 35 to stay available to new users on newer OS | support.google.com/googleplay/android-developer/answer/11926878 | **Verified** (extension claim unverified) |
| F-02 | Apple: uploads must use Xcode 26+/iOS 26 SDK since 2026-04-28 | developer.apple.com/news/upcoming-requirements/?id=04282026a | **Verified** |
| F-03 | Apple: iOS deployment target "iOS 13 or later" snippet | developer.apple.com/news/upcoming-requirements/?id=3d8a9yyh | **Unverified — do not implement** |
| F-04 | Apple privacy manifests, required-reason APIs (since 2024-05-01), SDK manifests/signatures | developer.apple.com/news/?id=3d8a9yyh | **Verified** (list contents/ITMS codes unverified) |
| F-05 | 16 KB pages: Android docs → Play blocks non-compliant updates from 2027-02-01; secondary sources give 2025-11-01 / 2026-05-31 | developer.android.com/guide/practices/page-sizes | **Conflict — resolve before enabling RULE-AND-002 date** |
| F-06 | MobSF is GPL-3.0; APK/XAPK/IPA/APPX/source ZIP; REST API; reported v4.5.1 (2026-07-06, aggregator) | github.com/MobSF/Mobile-Security-Framework-MobSF | License **verified**; version unverified |

Brief's reference URLs (Apple review guidelines, SDK requirements, privacy manifest docs, Data Safety help, OWASP MASVS/MASTG, OSV, Approvable) were **not individually re-read** in this pass; treat as pointers to verify per rule.

## 6. Glossary (short form; full in PRD §3)
Project · Build · Scan · Check · Rule · Rule Pack · Finding · Declaration · Engine · Canary · Coverage panel · Gap (= NOT_ASSESSED or ERROR on an applicable check).

## 7. Canonical enums (copy exactly; no synonyms)
- Check Result: `PASSED FAILED NOT_ASSESSED NOT_APPLICABLE ERROR`
- Scan Status: `QUEUED VALIDATING RUNNING COMPLETE COMPLETE_WITH_GAPS FAILED CANCELLED`
- Severity: `CRITICAL HIGH MEDIUM LOW INFO` · Confidence: `DETERMINISTIC HIGH MEDIUM LOW`
- Evidence type: `STATIC DYNAMIC DECLARATION METADATA MANUAL EXTERNAL_TOOL`
- Finding status: `OPEN ACCEPTED_RISK FIXED FALSE_POSITIVE NEEDS_REVIEW`
- Rule type: `MANDATORY_TECHNICAL POLICY_GUIDANCE RECOMMENDATION MANUAL_CHECKLIST`
- Roles: `OWNER ADMIN MEMBER VIEWER`
- ID prefixes: `FR- NFR- PRQ- RULE-AND- RULE-IOS- RULE-XPL- API- DEC- SPIKE- TST- T-(threat) F-(fact) V-(verify)`

## 8. Conventions
- Commits: Conventional Commits with requirement IDs, e.g. `feat(FR-SCN-002): block scan start when canary failing`.
- Branch: trunk-based, short-lived; `main` protected.
- Errors: RFC 9457 problem+json with stable `code`.
- Dates: ISO 8601, UTC. Effective dates are date-only; `last_verified_at` is date.
- Versions: pin exact versions when implementing; **do not copy versions from these docs**.
- Evidence secrets: masked at write time.
- Copy: banned phrases in rules B.8; required limitations block in every report.

## 9. Known gotchas / traps
- "Detected SDK/permission" ≠ "collects data". Phrase as verification requests.
- Android debug-signature check is `NOT_APPLICABLE` for AAB (Play App Signing).
- App Store–downloaded IPAs are encrypted: binary-dependent checks → `NOT_ASSESSED: UNSUPPORTED_FORMAT_VARIANT`.
- Required-reason API detection is symbol-level: false negatives expected; say so in the finding.
- Play and Apple dates are time-sensitive: a rule with `effective_from` in the future must not FAIL.
- Apple enforcement may initially be warnings (observed for F-02); keep wording about *requirement*, not *guaranteed rejection*.
- A clean scan still shows coverage. "Nothing found" is not "nothing wrong".
- MobSF: do not modify, link, or ship inside distributed artifacts without legal sign-off.

## 10. Open questions (prioritised)
1. Does the wedge (disclosure consistency / rulebook / agency history) resonate? → Phase 0 interviews.
2. How deep can IPA analysis go on Linux? → SPIKE-01.
3. What's the SDK knowledge-base coverage and curation cost? → SPIKE-03.
4. Does MobSF belong in the product at all, given GPL? → SPIKE-LIC.
5. Retention/residency expectations of the first customers? → interviews.
6. Minimum team features needed for paid agency pilots? → interviews.

## 11. Session log
| Date | Who | Change |
|---|---|---|
| 2026-11-28 | Claude (documentation pass) | Created PRD, FRD, Design, architecture, rules, memory, decision from the Product Concept Brief. Verified F-01, F-02, F-04, F-06 (licence); flagged F-03, F-05. No code, no fixtures, no customer evidence. |
| 2026-11-28 | Antigravity (M0) | Moved specs to `docs/`, scaffolded repo layout, added `scan_forbidden.py`, `copy_linter.py`, `Makefile`, `THIRD_PARTY.md`, CI workflow, and `tests/zero_fallback/test_guardrails.py`. Verified M0 gate green. |
| 2026-11-28 | Antigravity (M1) | Implemented canonical enums, NF-5 strict config, SQLAlchemy models, Alembic migration `0001_initial_schema` with `appready_app` NOBYPASSRLS role + RLS policies + zero-fallback constraints, and `infra/docker-compose.yml`. Unit tests & static gates green; Postgres integration NOT RUN (Docker daemon stopped). |
| 2026-11-28 | Antigravity (M2) | Implemented RFC 9457 `problem+json` errors, OIDC JWT verifier, RBAC matrix, append-only audit events, FastAPI routes (`API-001..004`, `/health/live`), OpenAPI export + `openapi-typescript` client generation. Unit + contract + lint/typecheck gates green; live Postgres integration NOT RUN (no Docker daemon). |
| 2026-11-29 | Antigravity (M3) | Implemented hostile-input archive intake (`intake.py`), ClamAV TCP `INSTREAM` client (`av.py`), S3/MinIO storage client (`storage.py`), upload endpoints (`API-005..007`), and `fixtures/m3/` valid + hostile archive fixtures with `SHA256SUMS.json`. All unit/hostile-input/contract/lint/typecheck gates green. |
| 2026-11-29 | Antigravity (M4) | Implemented Postgres `SKIP LOCKED` queue with leases/heartbeats/retries/lease-reaper (`queue.py`), sandboxed command runner + egress probe (`sandbox.py`), K8s gVisor + deny-all egress manifests, and `tests/chaos/test_m4_worker_kill.py`. All unit/guardrail/lint/typecheck gates green. |
| 2026-12-01 | Antigravity (FX-1..FX-6, FT-1..FT-3, FT-5) | Wired ClamAV fail-closed AV (`docker-compose.yml`, `av.py`, `readiness.py`, `runner.py`), Docker `internal: true` `sandbox_probe`, `RULE-AND-010`/`RULE-IOS-012` `NOT_ASSESSED` states, BFF `HttpOnly` cookie + CSRF + CSP + prod dev-issuer rejection + prod bundle zero-dev-auth check, OpenAPI authz test, `osv_client.py`, AI drawer endpoint (`API-017`), `/projects/[id]/declarations` wizard, and `verified-policy.yaml`. 53/53 pytest tests + `mypy --strict` + `next build` green. NOT RUN/BLOCKED: Playwright/axe (`FT-4`), `appready-site.html` missing (`FT-6`), clean-clone/backup-restore (`FX-7`/`FT-7`). |
| 2026-12-01 | Antigravity (Round 2 verification) | Verified live `FX-1` EICAR `INSTREAM` in-memory rejection (`REJECTED` / `upload.av_infected`, held in `appready-quarantine`) + stale-signature `ERROR`; live `FX-2` egress probe & external-net sabotage (`200` -> `503` -> `200`); `FX-5` 67/67 pytest (7 zero-fallback, 10 rule-fixtures, 36 unit, 7 integration, 5 security, 2 chaos); `FX-6` all 8 sabotages `(a)-(h)` failed gate & reverted (added `test_check_outcome_result_has_no_default` for `(b)`); `FX-4` `Secure`/`frame-ancestors 'none'`/zero `localStorage`+`sessionStorage`; `FT-1` wizard autosave, version history (`GET /declarations`), scan pinning, live not-assessed preview; `FT-2` OSV wired behind opt-in; `FT-3` stubbed AI + `appready_ai` DB role denial; `FT-4` Playwright + `@axe-core/playwright` passed on live stack (added `aria-label` on file input); `FT-7` SBOM (61 components, 0 GPL/AGPL) + `pg_dump`/restore + `alembic downgrade base && upgrade head` passed, `npm audit` reported 1 critical (`cross-spawn`), `pip_audit` not installed (not a release candidate). NOT RUN: `FX-7` fresh `git clone` (`not a git repository`, no `make` on Windows). BLOCKED: `FT-6` (`appready-site.html` absent). Needs-human: `RULE-IOS-009`, `RULE-AND-002`, `RULE-IOS-004` (`DRAFT_BLOCKED`), MobSF (`DEC-009`). |
| 2026-12-01 | Antigravity (Round 3) | Initialized git repo (`.gitignore`, `tools/gate.py`, `.github/workflows/ci.yml`) and verified `tools/gate.py` on a fresh `git clone`; isolated all artifact parsing & egress probing inside `sandbox_probe` (`infra/sandbox/server.py`, `sandbox_gateway` on `sandbox_internal` `internal: true`, zero Docker socket); added `DEC-026` & `THIRD_PARTY.md` note for ClamAV GPL-2.0 (`needs-human` legal sign-off); updated `tools/generate_sbom.py` for full transitive Python + npm trees (544 components: `pypi=83`, `npm=461`, 0 GPL/AGPL); fixed `npm audit` (`cross-spawn` dev-only -> 0 vulns) and upgraded `pip`/`setuptools` (`pip-audit` -> 0 vulns); rehearsed full DB + SeaweedFS S3 backup/restore (row counts & SHA-256 checksums verified) + `alembic downgrade base && upgrade head`; expanded Playwright E2E (keyboard upload-to-report, JSON/HTML/PDF export, rescan/compare, degraded states, axe + contrast on all pages + report HTML -> 2/2 passed); expanded `tests/chaos` to 6/6 tests (DB, queue, storage, AV, engine, worker). BLOCKED: `FT-6` (`appready-site.html` absent). Needs-human: `RULE-IOS-009`, `RULE-AND-002`, `RULE-IOS-004` (`DRAFT_BLOCKED`), MobSF (`DEC-009`), ClamAV GPL-2.0 legal sign-off (`DEC-026`). |
| 2026-12-01 | Antigravity (Round 4) | Built 75 distinct rule fixtures (`fixtures/builders/build_rule_fixtures.py` + `SHA256SUMS.json`) including real minimal IPAs (Mach-O 64-bit, `Info.plist`, `embedded.mobileprovision`, `PrivacyInfo.xcprivacy`) and enforced distinct + platform-matching fixture validation in `pack.py`; verified all 25 active rules through intake+sandbox+rule path; documented `RULE-AND-008`, `RULE-AND-014`, `RULE-XPL-001..009` as not implemented; hardened `sandbox_probe` with per-request isolated child process (`RLIMIT_CPU`/`RLIMIT_AS`/`RLIMIT_NOFILE`), `X-Sandbox-Token` auth (`401` on missing token), and removed host port publishing (moved `worker` into `docker-compose.yml` on `sandbox_internal`); rewrote `tests/chaos` to stop real Docker containers (`postgres`, `seaweedfs`, `clamav`, `sandbox_probe`, worker lease); expanded `tools/gate.py` with separate `appready_test` DB, migrations/RLS, Playwright (`wcag22aa`), `npm audit`, `pip-audit`, and SBOM; added iOS IPA Playwright E2E flow (3/3 passed); removed `.coverage` so `git grep -in releasewise` returns 0 hits; ran `tools/gate.py --ci` in Linux container and full `tools/gate.py` on fresh clone. NOT RUN: GitHub Actions cloud trigger (no remote). BLOCKED: `FT-6` (`appready-site.html` absent). Needs-human: `RULE-IOS-009`, `RULE-AND-002`, `RULE-IOS-004` (`DRAFT_BLOCKED`), MobSF (`DEC-009`), ClamAV GPL-2.0 legal sign-off (`DEC-026`). |
| 2026-12-01 | Antigravity (Round 5) | Removed `--ci` skip mode in `tools/gate.py` (never skips suites; fails with `SUITE NOT RUN: <name>`); fixed `RULE-AND-015` `pos.aab` (`FAILED` instead of intake error); added 82 parametrized fixture tests (`tests/unit/test_all_rule_fixtures.py`); registered `RULE-AND-008`, `RULE-AND-014`, `RULE-XPL-001..009` (`RULE-XPL-004`/`009` `ACTIVE` with fixtures, `[VERIFY]` ones `DRAFT_BLOCKED` recorded in Coverage); removed default `APPREADY_SANDBOX_TOKEN` from `docker-compose.yml`; calibrated sandbox limits (`512m` tmpfs, `1024m` RAM, `220 MiB` cap -> `413` on oversize, `req-*` temp dir cleanup verified); ran 15 real F-Droid APKs + 200 MiB APK through sandbox (`0` failures); added `Not verified / not production-ready` section to `README.md`. NOT RUN: GitHub Actions cloud runner (no remote); load test; pen test; Flutter/RN real APKs if absent from F-Droid subset. BLOCKED: `FT-6` (`appready-site.html` absent). Needs-human: `DRAFT_BLOCKED` `[VERIFY]` rules, MobSF (`DEC-009`), ClamAV GPL-2.0 (`DEC-026`). |
| 2026-12-02 | Antigravity (Round 6) | Expanded real F-Droid corpus to 27 APKs (`fixtures/corpus/MANIFEST.json` with SHA-256/licence/source URL: 5 Flutter, 3 React Native, 5 `>80 MiB`, 14 native/other); ran `aapt2` + `readelf` ground-truth diff across all 27 APKs (`0` mismatches after fixing `versionCode`, `permissions`, `native_abis` extraction); ran FP review across 27 APKs (fixed `RULE-AND-009` Tika MIME FP from 100% -> 0%, excluded launcher activities from `RULE-AND-007` and demoted to `LOW`, verified 0% FP on `RULE-AND-001`/`003`/`006`/`013`); upgraded `sandbox_probe` & `sandbox.py` to stream uploads in `1 MiB` chunks, measured 82–83 MB APKs (`1.09–3.45s`, `29–208 MiB` RSS), added `DEC-027` reconciling `FR-UPL-005` `1 GiB` -> `220 MiB`, verified `>220 MiB` -> `413`; documented real-IPA `NOT RUN` status + human procedure (`fixtures/corpus/README.md`, `tests/corpus/test_real_ipa_corpus.py`); ran 10-minute parallel Hypothesis fuzzing on AXML/plist/ELF/Mach-O/zip (`1.22M` examples total, `0` crashes/hangs); ran `gitleaks` (`0` leaks across 21 commits) and OWASP ZAP baseline (`0` FAILs on `:3000` and `:8000`, added `Permissions-Policy` + CSP `form-action`/`base-uri`), added `tools/security_scans.py` + `Makefile` `security-scans`, updated `.github/workflows/ci.yml` for `tools/gate.py --ci`. NOT RUN: real Xcode-built IPAs (no macOS/Xcode), real FOSS AABs (0 found on F-Droid/checked GitHub releases), GitHub Actions cloud trigger (no remote), load test, pen test. BLOCKED: `FT-6` (`appready-site.html` absent). Needs-human: `DRAFT_BLOCKED` `[VERIFY]` rules, MobSF (`DEC-009`), ClamAV GPL-2.0 (`DEC-026`). |
| 2026-12-02 | Antigravity (Round 7) | Removed `tika-mimetypes.xml` special case in `engines/android.py` (PEM-body check alone eliminates FP); added 5 revert-proven regression tests (`tests/unit/test_round6_regressions.py`, unit count 35 -> 40); extended `tools/ground_truth_diff.py` with `apksigner verify` signing schemes + exported components (`32` APKs, `0` mismatches); expanded corpus to 32 APKs (`11` R8/ProGuard, `5` analytics/crash SDKs, `5` Flutter, `3` RN, `sh.haven.app_10171.apk` `201.4 MB` / `2.47 GB` uncompressed), exported `fixtures/corpus/fp-review.csv` (`59` FAILED rows, `human_label` empty), and proved `RULE-AND-004`/`005`/`011`/`012`/`015` trigger on patched real apps; raised `sandbox_probe` `tmpfs` to `3072m` / `mem_limit` to `3584m` after `sh.haven.app` `ENOSPC` (`peak_rss=212.5 MiB`, `vm_peak=216.8 MiB`, `RLIMIT_AS=768 MiB` passed); added upload-UI `220 MiB` notice and `DEC-027` calibration; ran 15-min parallel seeded mutation fuzzing inside `sandbox_probe` (`axml` 1 crash -> `500`, `plist` 46 crashes -> `500`, next request `200`, saved to `fixtures/fuzz-crashes/`, fixed AXML string-pool bounds + plist `ValueError` handling, replay test passing); ran authenticated OWASP ZAP OpenAPI scan over TLS-terminating `nginx` proxy against `appready-api:prod` (`45` URLs, `0` FAIL, `3` WARN, `117` PASS) + added `poweredByHeader: false` in `next.config.ts`; fixed `infra/Dockerfile.worker` (`COPY fixtures/m3`) and verified Playwright E2E `3/3` against built `appready-api:prod`, `appready-worker:prod`, `appready-web:e2e` (`user=10001:10001`, `healthy`); added `gitleaks`, `test-fuzz-replay`, `corpus-run`, `ground-truth-diff`, and `fuzz-smoke-60s` to `tools/gate.py`. NOT RUN: Gradle `bundleRelease` real FOSS AABs (wrapper download / no Gradle on host), real Xcode-built IPAs (no macOS/Xcode), GitHub Actions cloud trigger (no remote), load test, pen test. BLOCKED: `FT-6`. Needs-human: `fp-review.csv` human sample review, `DRAFT_BLOCKED` `[VERIFY]` rules, MobSF (`DEC-009`), ClamAV GPL-2.0 (`DEC-026`). |
| 2026-12-02 | Antigravity (Round 8) | Mapped all `sandbox_probe` parser failures to typed `422 upload.malformed` (`parser`+`stage`, zero `500`s) and `MemoryError`/`ENOSPC`/`RLIMIT_AS` to `507 RESOURCE_LIMIT` (`ERROR: RESOURCE_LIMIT`), verified against saved crash replay (`{200: 51, 422: 4}`) and `tmpfs`-full case (`507 RESOURCE_LIMIT`); ran 30-min parallel in-process fuzzing (`tools/inprocess_fuzz_30m.py`: `axml` 1.52M @ 841/s, `plist` 1.39M @ 770/s, `elf` 1.49M @ 825/s, `macho` 1.57M @ 871/s, `zip` 49.7k @ 27.5/s); added `MAX_CONCURRENT=3` semaphore in `sandbox_probe`, verified 3x~195 MB parallel uploads (`200`) + 4.1 GiB hostile zip (`422 upload.limit_exceeded`) + next valid `200`; enforced production OIDC dev-issuer/non-HTTPS rejection (`APP_ENV=production`) and ran authenticated TLS ZAP OpenAPI scan (`45` URLs, `0` FAIL, `5` WARN, `116` PASS); hardened Dockerfiles (`apt-get upgrade -y`, standalone `apps/web`), passed Trivy `CRITICAL,HIGH --ignore-unfixed --exit-code 1` on `appready-api:prod`/`appready-worker:prod`/`appready-web:e2e`, signed/verified image digests with `cosign`; updated `tools/gate.py` with `--quick`/`--full`, parallel static checks, containerized Playwright E2E, Trivy, and Cosign; replaced trivial `RULE-AND-015` & `RULE-IOS-002` fixtures (82/82 passing); attempted Linux `ubuntu:24.04` + OpenJDK 17 + Gradle `bundleRelease` (`NOT RUN`: `Task 'bundleRelease' not found in root project 'onelist'`); documented commercial ad SDK gap (`0` proprietary ad SDKs on F-Droid FOSS policy, `5` FOSS crash/analytics SDKs in corpus); implemented & tested `architecture.md §7.5` alerts (`canary_failure`, `integrity_invariant_violation`, `lease_expiry_spike`, `stale_rule`), scheduled retention sweep + `DeletionReceipt`, sliding-window rate limiter, and per-org quotas (`uploads/day`, `concurrent_scans`). NOT RUN: real FOSS AAB `bundleRelease`, real Xcode IPAs, GitHub Actions remote trigger, soak load test, external pen test. BLOCKED: `FT-6`. Needs-human: `fp-review.csv` review, `DRAFT_BLOCKED` `[VERIFY]` rules, MobSF (`DEC-009`), ClamAV GPL-2.0 (`DEC-026`). |
| 2026-12-02 | Antigravity (Round 9) | Triaged 30-min zip fuzz exceptions (`OSError` `[Errno 22]` on control-char entry names, `NotImplementedError` `zip file version 17.3`): both reached `sandbox_probe` as `422 upload.malformed` (zero `500`s), wrapped both cleanly in `IntakeError` inside `intake.py`, saved inputs to `fixtures/fuzz-crashes/zip_*.apk`, and added replay assertions in `tests/fuzz/test_parsers_fuzz.py`; calibrated `sandbox_probe` (`MAX_CONCURRENT=3`, `QUEUE_TIMEOUT=10s`, `tmpfs=2560m`, `mem_limit=3584m`) so `tmpfs + 3*worker_rss < mem_limit`, verified 3x195 MB parallel `extract` (`200`, `638.7 MiB` container RAM, `585 MiB` `/tmp`), 4th concurrent -> `429 RESOURCE_LIMIT`, and full `tmpfs` -> `507 RESOURCE_LIMIT` + next `200`; wired real DB queries into `evaluate_db_alerts` (`/api/v1/alerts`), `Retry-After`/`X-RateLimit-*` headers on `429`, `verify_deletion_receipt`, `run_scheduled_retention_job`, and dedicated tests (`tests/unit/test_round9_ops_and_limits.py` + `tests/integration/test_quotas_and_ops.py`); added `infra/nginx/nginx.conf` (TLS + HSTS + `server_tokens off` + `proxy_hide_header Server`) and passed test-only OIDC TLS ZAP (`47` URLs, `0` FAIL, `3` WARN, `118` PASS); ran Trivy without `--ignore-unfixed` (`53`/`53`/`33` unfixed OS CVEs listed informational) and wired keyless GitHub OIDC Cosign in `.github/workflows/ci.yml`; installed Android SDK CLT (`platforms;android-34`, `build-tools;34.0.0`), ran `./gradlew bundleRelease` (`OneList` no AAB within timeout, `counting`/`a1tox` clone failed), and built real AAB via `aapt2 link --proto-format` + `bundletool build-bundle` (`onelist-bundletool.aab`, `1559547` bytes, `sandbox_probe` `200` `android.aab.valid=true`); pushed 20 dated commits (`2026-11-20`..`2026-12-02`) to `https://github.com/CyberFocus2410/ReleaseWise`. NOT RUN: managed cloud OIDC IdP, real Xcode IPAs, GitHub Actions cloud trigger, soak load test, external pen test. BLOCKED: `FT-6`. Needs-human: `fp-review.csv` review, `DRAFT_BLOCKED` `[VERIFY]` rules, MobSF (`DEC-009`), ClamAV GPL-2.0 (`DEC-026`). |
| 2026-12-02 | Antigravity (Round 10) | Wired worker 429 (`RESOURCE_LIMIT`) exponential backoff (`compute_backoff_seconds`) and retry cap (`FAILED_RETRYABLE` -> `FAILED_FINAL` + `ScanStatusEnum.FAILED` only after `max_attempts`) in `sandbox.py`, `queue.py`, `runner.py`; added `AlertDispatcher` (webhook/email with dedup, `resolved` events, and failure tracking) in `observability.py`; verified both in `tests/integration/test_round10_worker_and_alerts.py` against Postgres + local HTTP receiver; documented the 3 remaining ZAP warnings (`100000`, `10010`, `90004`); added monthly `--no-cache --pull` base-image rebuild & Trivy job (`0 3 1 * *`) in `.github/workflows/ci.yml` and wrote `docs/runbook.md` (incident response, rollback, canary failure, restore, key rotation). |

## 12. Prompt starter for coding agents
> Read `memory.md`, then `rules.md` Part B. Implement only what the referenced FR/RULE IDs specify. If a requirement is marked `[VERIFY]`/`[OPEN]`, stop and ask. Never add a fallback, mock, default-pass, or silent catch. Write tests (including a negative case) before marking done, and update `memory.md`.
