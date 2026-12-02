# AppReady AI Runbook Drill Checklists

Actionable verification checklists for `docs/runbook.md` procedures.

## 1. Restore Drill Checklist (`pg_dump` + SeaweedFS S3)
- [ ] Capture pre-backup row counts (`organizations`, `projects`, `builds`, `scans`) and object SHA-256 checksums.
- [ ] Take consistent DB dump (`pg_dump -Fc -U appready_migrator appready_test > backup.dump`) and mirror S3 buckets.
- [ ] Restore dump into isolated drill DB (`pg_restore --clean --if-exists -d appready_drill backup.dump`) and restore S3 object(s).
- [ ] Verify restored row counts match pre-backup counts 1:1.
- [ ] Verify restored S3 object SHA-256 matches `builds.sha256` and drop temporary drill DB.

## 2. Rollback Drill Checklist (Image Digest + Alembic Downgrade)
- [ ] Verify Cosign signature on target rollback image digest (`cosign verify-blob --key infra/cosign/cosign.pub --signature infra/cosign/image-digests.sig infra/cosign/image-digests.txt`).
- [ ] On drill DB, record current Alembic revision (`alembic current`).
- [ ] Execute schema downgrade (`alembic downgrade -1`) and verify target revision (`0003_ai_readonly_role`).
- [ ] Re-apply forward migration (`alembic upgrade head`) and confirm schema returns to `0004_alert_states`.

## 3. Canary Failure Drill Checklist (`canary_failure`)
- [ ] Verify `/api/v1/health/ready` returns `503` when `sandbox-egress` or `clamav` canary fails.
- [ ] Confirm `GET /api/v1/alerts` emits `canary_failure` (`CRITICAL`) and `AlertDispatcher` sends `firing` webhook/SMTP.
- [ ] Restore canary health, confirm `/api/v1/health/ready` returns `200`, and confirm `resolved` alert is emitted.

## 4. Key Rotation Drill Checklist
- [ ] Add new JWKS `kid` alongside old `kid`, issue token with new `kid`, verify `200`, remove old `kid`, verify old token `401`.
- [ ] Rotate `APPREADY_SANDBOX_TOKEN` across `sandbox_probe` and `worker` and verify `200` on `/parse` (`401` with old token).
- [ ] Rotate local Cosign keypair (`cosign generate-key-pair`), re-sign `image-digests.txt`, and verify `Verified OK` with new `cosign.pub`.
