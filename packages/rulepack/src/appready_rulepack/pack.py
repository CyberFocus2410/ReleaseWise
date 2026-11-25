"""Signed Rule Pack builder and verifier (architecture.md §3.6, rules.md A.1, T-11)."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, Field

from appready_rule_engine.models import RuleDefinition


class RulePackError(Exception):
    """Raised when a Rule Pack fails schema validation or signature verification."""


class RulePackManifest(BaseModel):
    version: str = Field(min_length=1)
    released_at: str = Field(min_length=1)
    rules: list[RuleDefinition]
    tables: dict[str, Any] = Field(default_factory=dict)


@dataclass(frozen=True)
class SignedRulePack:
    manifest: RulePackManifest
    signature_b64: str
    signed_by: str


def canonical_pack_bytes(manifest: RulePackManifest) -> bytes:
    """Serialize manifest deterministically for Ed25519 signing/verification."""
    payload = manifest.model_dump(mode="json")
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def validate_rule_fixtures(rule: RuleDefinition) -> None:
    """Reject any rule whose fixtures are not distinct or mismatch its platform (Round 4 Item 1)."""
    all_paths = [rule.fixtures.positive, rule.fixtures.negative, *rule.fixtures.edge]
    if len(set(all_paths)) < 3:
        raise RulePackError(
            f"Rule {rule.id} fixtures must be 3 distinct files (got {all_paths})."
        )
    if rule.platform.value == "CROSS":
        allowed_exts = {".apk", ".aab", ".ipa"}
    elif rule.platform.value == "ANDROID":
        allowed_exts = {".apk", ".aab"}
    else:
        allowed_exts = {".ipa"}
    for p in all_paths:
        ext = Path(p).suffix.lower()
        if ext not in allowed_exts:
            raise RulePackError(
                f"Rule {rule.id} ({rule.platform.value}) fixture {p!r} "
                f"has invalid extension {ext!r}"
            )


def build_and_sign_pack(
    *,
    version: str,
    released_at: str,
    rules_dir: Path,
    tables: dict[str, Any] | None,
    private_key: Ed25519PrivateKey,
    signed_by: str,
) -> SignedRulePack:
    """Load all YAML rules from `rules_dir`, validate schema/sources/fixtures, and sign."""
    rules: list[RuleDefinition] = []
    for yml in sorted(rules_dir.glob("*.yaml")):
        raw = yaml.safe_load(yml.read_text(encoding="utf-8"))
        rule = RuleDefinition.model_validate(raw)
        validate_rule_fixtures(rule)
        rules.append(rule)

    if not rules:
        raise RulePackError("Rule pack cannot be empty")

    manifest = RulePackManifest(
        version=version,
        released_at=released_at,
        rules=rules,
        tables=tables or {},
    )
    sig = private_key.sign(canonical_pack_bytes(manifest))
    return SignedRulePack(
        manifest=manifest,
        signature_b64=base64.b64encode(sig).decode("ascii"),
        signed_by=signed_by,
    )


def write_signed_pack(pack: SignedRulePack, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    envelope = {
        "signed_by": pack.signed_by,
        "signature": pack.signature_b64,
        "manifest": pack.manifest.model_dump(mode="json"),
    }
    out_path.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_and_verify_pack(pack_path: Path, public_key: Ed25519PublicKey) -> SignedRulePack:
    """Load a signed Rule Pack JSON and verify its Ed25519 signature."""
    if not pack_path.exists():
        raise RulePackError(f"Rule pack not found: {pack_path}")
    try:
        envelope = json.loads(pack_path.read_text(encoding="utf-8"))
        manifest = RulePackManifest.model_validate(envelope["manifest"])
        sig_b64 = str(envelope["signature"])
        signed_by = str(envelope["signed_by"])
        sig_bytes = base64.b64decode(sig_b64)
        public_key.verify(sig_bytes, canonical_pack_bytes(manifest))
    except (KeyError, ValueError, InvalidSignature) as exc:
        raise RulePackError(f"Rule pack verification failed: {exc}") from exc

    return SignedRulePack(manifest=manifest, signature_b64=sig_b64, signed_by=signed_by)
