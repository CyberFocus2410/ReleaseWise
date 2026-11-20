# Third-Party Dependencies & Licences

Every dependency is pinned and its licence verified against PyPI/npm metadata before installation.
No GPL or AGPL dependencies are included in the shipped application (DEC-009, `rules.md` B.4).

## Python (Dev / Guardrails — M0)

| Package | Version | Licence | Purpose |
|---|---|---|---|
| `ruff` | `0.17.6` | MIT | Python linter and formatter |
| `mypy` | `2.4.1` | MIT | Strict static type checker |
| `pytest` | `9.2.0` | MIT | Test runner |
| `pytest-cov` | `7.1.0` | MIT | Coverage reporting |

## Node / TypeScript (Dev / Guardrails — M0)

| Package | Version | Licence | Purpose |
|---|---|---|---|
| `typescript` | `5.9.3` | Apache-2.0 | TypeScript compiler (`tsc --noEmit`; pinned 5.x for `openapi-typescript` peer dep) |
| `eslint` | `10.16.0` | MIT | TypeScript/JS linter |
| `prettier` | `3.10.1` | MIT | Code formatter |
| `openapi-typescript` | `7.13.0` | MIT | Typed TS client generation from OpenAPI |

## Installed for M1–M14

| Package | Version | Licence | Purpose |
|---|---|---|---|
| `fastapi` | `0.165.0` | MIT | API framework |
| `uvicorn` | `0.55.0` | BSD-3-Clause | ASGI server |
| `pydantic` | `2.14.4` | MIT | Boundary validation |
| `pydantic-settings` | `2.16.3` | MIT | Typed configuration |
| `sqlalchemy` | `2.1.9` | MIT | ORM / SQL core |
| `alembic` | `1.20.1` | MIT | Schema migrations |
| `asyncpg` | `0.32.0` | Apache-2.0 | PostgreSQL async driver (chosen over `psycopg` LGPL-3.0) |
| `greenlet` | `3.5.6` | MIT AND PSF-2.0 | Required by `sqlalchemy[asyncio]` |
| `pyjwt` | `2.15.1` | MIT | JWT / OIDC token verification |
| `cryptography` | `50.0.2` | Apache-2.0 OR BSD-3-Clause | Ed25519 rule-pack signing & envelope encryption |
| `httpx` | `0.29.0` | BSD-3-Clause | Async HTTP client (OIDC, SSRF-safe fetcher) |
| `boto3` | `1.44.13` | Apache-2.0 | S3-compatible object storage client |
| `pyyaml` | `6.0.4` | MIT | Rule pack YAML parsing |
| `jsonschema` | `4.26.0` | MIT | Rule pack & AI output schema validation |

## Sidecar / External Service Containers (Not Linked)

| Service | Image / Version | Licence | Boundary & Legal Status |
|---|---|---|---|
| `clamav` | `clamav/clamav:stable` | GPL-2.0 | Runs unmodified in a separate Docker container; API/worker communicate strictly over TCP `INSTREAM` socket (`DEC-026`). **Needs legal sign-off (`needs-human`).** |
