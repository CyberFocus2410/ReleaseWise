# prompt-fix-and-build.md — Remediation + Remaining Features

Paste everything under **BEGIN PROMPT** into your coding agent, in the repo that already contains the M0–M14 work. It follows `docs/prompt.md` (operating loop, zero-fallback rules, evidence protocol). Where they conflict, `docs/rules.md` Part B wins.

## BEGIN PROMPT

Your previous report marked M0–M14 "built & verified", but several milestone gates were never met. **Reopen M3, M4, M11 and M14.** Do not use the word "verified" for anything until you have run it in this session and pasted the output. Work in the order below. After each item post: *IDs · commands run · real output excerpts · sabotage result · gaps · needs-human*. If something cannot run (no Docker, no network), mark it **NOT RUN**, never "passed".

### PART 1 — Fix what is not actually done

**FX-1 · Antivirus must fail closed (FR-UPL-007, M3).**
Add a real ClamAV service to `docker-compose.yml` with a healthcheck and wire `av.py` to it. Rules: AV unreachable or signatures stale → intake returns `ERROR` (`ENGINE_CRASH`/`STORAGE_FAILURE` as appropriate), build stays in quarantine, platform readiness reports AV down. **No code path may skip AV when it is unconfigured.** `APP_ENV=production` must refuse to boot without AV config.
*Evidence:* EICAR file rejected; clean file promoted; stop the AV container mid-run → upload held in quarantine with a visible error and `/health/ready` 503.

**FX-2 · Prove sandbox and no-egress (T-03/T-04, M4).**
The gVisor YAML is not active on Windows Docker, so implement what *can* be proven locally: workers on a Docker `internal: true` network, read-only rootfs, non-root, dropped capabilities, memory/CPU/pids limits, tmpfs scratch. Add a readiness probe that attempts outbound connections (HTTP, DNS, cloud-metadata IP) from inside a worker and **fails readiness if any succeed**. Keep the K8s gVisor manifests and label them clearly "NOT VERIFIED on this host". Do not claim gVisor isolation.
*Evidence:* probe output showing every outbound attempt blocked; sabotage — give the worker an external network → readiness must go red.

**FX-3 · Missing result states (M6/M7/M12).**
`RULE-AND-010` and `RULE-IOS-012` (OSV) must produce `NOT_ASSESSED` with reasons `INSUFFICIENT_IDENTIFIERS` or "lookup disabled by your organisation" until FT-2 ships. They must appear in the Coverage panel, never be absent, never `PASSED`. Add a repo-wide test: for every scan, `count(check_result) == count(applicable rules in pinned pack)`.

**FX-4 · Production auth hardening (DEC-018).**
The Dev OIDC button, local token server and "paste a token" box must be impossible in production: compiled out or gated by a build-time flag, and the API must reject tokens from the dev issuer when `APP_ENV=production`. Replace `localStorage` token storage with an httpOnly, Secure, SameSite cookie via a small server-side session layer (BFF). Add CSP, `X-Content-Type-Options`, `frame-ancestors none`, CSRF protection for cookie auth.
*Evidence:* tests proving a dev-issuer token is rejected in production mode; the production bundle contains no dev-sign-in strings; cookie flags asserted in E2E.

**FX-5 · Test depth.**
Report counts per category (unit, rule fixtures, integration, security, chaos, zero-fallback). Required minimums: positive/negative/edge fixtures for **every active rule** asserting exact result and reason code; hostile-archive set (zip bomb, traversal, symlink loop, truncated, type mismatch, oversize, nested, polyglot); cross-tenant matrix over **every** endpoint; SSRF corpus (private ranges, metadata IP, DNS rebinding, redirect chains); prompt-injection fixtures; log-scrub test; chaos (kill DB, queue, storage, AV, engine, worker mid-scan). Generate the endpoint list from the OpenAPI spec so a new endpoint without an authz test fails CI.

**FX-6 · Sabotage checks (mandatory, paste the failures).**
Run each, show the gate failing, then revert: (a) evaluator returns `None`; (b) default `result` to `PASSED`; (c) break a canary expectation; (d) disable RLS on one table; (e) give a worker egress; (f) remove AV from compose; (g) enable the dev issuer in production mode; (h) alter a rule's expected result in a fixture. Any sabotage that does not fail the gate means the gate is inadequate — fix it.

**FX-7 · Clean-clone gate.**
On a fresh clone: `make setup && make up && make gate`. Paste counts, exit codes and elapsed time. `docs/memory.md` session log updated honestly (NOT RUN items listed).

### PART 2 — Build the remaining features

**FT-1 · Declarations wizard (S-10, FR-PRV-001/002, FR-LST-001…004).**
Full ≤25-question privacy questionnaire (data types, purposes, sharing, retention, user controls, account creation/deletion, login/review credentials, ads, purchases, third-party services, tracking), Google Data Safety manual entry, Apple privacy answers manual entry, store-listing forms with length/placeholder checks (limits come from the signed rule pack, not code), icon/screenshot format checks. Autosave with versioning; each scan pins a declaration-set version; the pre-scan checklist shows live "N checks will be not assessed" counts. Validation errors inline and accessible. No prefilled sample data.

**FT-2 · OSV lookup client (RULE-AND-010 / IOS-012, DEC-020).**
Runs **in the API, never in workers**; sends only package coordinates; per-org opt-in (default off); cached with TTL; rate-limited with backoff; typed failures. Provider unreachable → `NOT_ASSESSED` with a reason, never an empty "no vulnerabilities". Identification only from real version evidence (`.version` files, `pom.properties`, framework plists); otherwise `INSUFFICIENT_IDENTIFIERS`. Fixtures with a known vulnerable version served by a local OSV-compatible test server in integration tests only.

**FT-3 · AI explanation button (API-017, FR-AI-001…005, DEC-014).**
Wire `ai_gateway.py` into the findings drawer. States: off (org disabled, with how to enable), loading, success (labelled "AI-generated explanation"), unavailable (labelled absence + curated remediation). Output must pass the JSON schema and every cited source ID must exist in the rule's sources, else rejected. Prove the AI DB role cannot write findings. Prompt-injection fixtures in app name/plist values/policy text must not alter output structure.

**FT-4 · Playwright E2E and axe (M11).**
Real stack, real fixtures: sign-in (cookie session) → project → upload fixture → scan → findings → evidence drawer → export JSON/HTML/PDF → rescan → compare; degraded paths (AV down banner, platform paused, stale rule, `COMPLETE_WITH_GAPS`); keyboard-only upload→report; axe on every page and the report HTML; contrast tests; assert no hardcoded sample data in the production bundle. Videos/traces stored as CI artifacts.

**FT-5 · Blocked rules — enable only with verified inputs.**
Create `packages/rulepack/inputs/verified-policy.yaml` with empty fields and comments for: iOS minimum deployment target + source URL + date read (V-01, `RULE-IOS-009`); 16 KB effective date + source (V-02, `RULE-AND-002`); Apple's commonly-used SDK list + source (V-03, `RULE-IOS-004`). **You must not fill these from memory or search snippets.** If the file is empty, those rules stay `DRAFT_BLOCKED` and the Coverage panel shows them as such. When a human fills it, add a test that fails if any value lacks a URL and a `read_on` date.

**FT-6 · Marketing website (separate app).**
Create `/apps/marketing` from the provided `appready-site.html` (Three.js scene, sections, copy). Productionise: static build, Three.js bundled from a pinned dependency (not a CDN), CSP, Lighthouse accessibility ≥ 95, reduced-motion and no-WebGL paths verified, no analytics by default. **Copy rules:** no approval guarantees, no invented metrics, testimonials, logos, customer counts or prices; the pre-launch notice stays until real uploads are accepted; limitations text from `Design.md` §8.3 stays verbatim. Brand name stays provisional until DEC-024 is resolved.

**FT-7 · Release candidate.**
Backup/restore and migration rollback rehearsals with output; SBOM + image signing + vulnerability gate; licence audit (no GPL/AGPL shipped; MobSF stays disabled). Final Readiness Report per `prompt.md` §9, listing every NOT RUN / BLOCKED / DEFERRED item and stating AppReady has not been validated with customers.

### Stop and ask when
A `[VERIFY]`/`[OPEN]` fact is needed; a control cannot be implemented as specified; a licence is unclear; you are tempted to skip, soften or mock anything to get green.

## END PROMPT