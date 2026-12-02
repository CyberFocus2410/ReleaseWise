# AppReady AI Operations Runbook

Operational procedures for incident response, rollback, canary failures, backup/restore, key rotation, and monthly supply-chain rebuilds.

## 1. Incident Response
1. **Triage:** Check `/api/v1/health/ready`, `/api/v1/alerts`, and `/api/v1/metrics`. Alerts (`canary_failure`, `integrity_invariant_violation`, `lease_expiry_spike`, `stale_rule`) are routed via `AlertDispatcher` to the configured webhook/on-call email with dedup and `resolved` events.
2. **Containment:** If an upload or parser anomaly is suspected, inspect `sandbox_probe` (`docker stats` / `df -m /tmp`) and quarantine bucket `appready-quarantine`. Never relax `internal: true` on `sandbox_internal`.
3. **Post-incident:** Record root cause, affected scan/build IDs, and remediation in `docs/memory.md`.

## 2. Rollback
1. **Application rollback:** Re-deploy the previous Cosign-verified image digest (`cosign verify-blob` / `cosign verify` against `infra/cosign/cosign.pub` or GitHub OIDC Rekor entry).
2. **Database rollback:** Verify Alembic downgrade on a staging copy first (`alembic -c services/api/alembic.ini downgrade -1`), then apply to production after taking a `pg_dump` snapshot.

## 3. Canary Failure (`canary_failure`)
1. `sandbox-egress` canary failure means egress probing detected an unexpected outbound connection from `sandbox_probe` -> `/api/v1/health/ready` immediately returns `503` (fail-closed) and new scans pause. Verify `infra_sandbox_internal` has `internal: true` and no external network is attached.
2. `own-android` / `clamav` canary failure means deterministic rule evaluation or AV `INSTREAM` failed. Restart `clamav` / `sandbox_probe`, verify `freshclam` signature age, and confirm `/api/v1/health/ready` returns `200` and `AlertDispatcher` emits `resolved`.

## 4. Backup & Restore
1. **Backup:** Run `pg_dump -Fc` on PostgreSQL and mirror `appready-quarantine`, `appready-validated`, and `appready-reports` S3 buckets.
2. **Restore:** Restore DB via `pg_restore --clean --if-exists`, sync S3 objects back to SeaweedFS, verify row counts across `organizations`, `projects`, `builds`, `scans`, `findings`, and verify SHA-256 object checksums against `builds.sha256`.
3. **Retention verification:** Scheduled retention (`run_scheduled_retention_job`) purges expired quarantine objects and emits SHA-256 `DeletionReceipt` records verifiable via `verify_deletion_receipt`.

## 5. Key Rotation
- **OIDC JWKS:** Add the new public key (`kid`) to the IdP JWKS endpoint before signing tokens with it; `OIDCVerifier` caches JWKS by `kid` and rejects unknown/expired keys.
- **`APPREADY_SANDBOX_TOKEN`:** Generate a 32-byte hex secret, update `sandbox_probe` and `worker` environment simultaneously, and restart both services.
- **Cosign / Rulepack keys:** CI uses keyless GitHub OIDC (`id-token: write`); for local/offline keys (`infra/cosign/cosign.key`), rotate via `cosign generate-key-pair` and commit only the new `cosign.pub`. Rulepack Ed25519 keys are rotated by publishing a new `signed_by` key in `packages/rulepack/`.

## 6. Monthly Base-Image Rebuild & Trivy Reporting
- `.github/workflows/ci.yml` runs `monthly-base-rebuild` on `0 3 1 * *` (1st of every month at 03:00 UTC) with `docker build --no-cache --pull`.
- Trivy enforces `--severity CRITICAL,HIGH --ignore-unfixed --exit-code 1` and archives full `--exit-code 0` JSON reports (including unfixed upstream OS CVEs) as CI artifacts for review.
