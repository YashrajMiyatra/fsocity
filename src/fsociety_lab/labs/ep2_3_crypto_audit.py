"""EP2.3 — Cryptographic Hygiene Review: spot weak password hashing."""

from __future__ import annotations

import json
from pathlib import Path

from fsociety_lab.models import Lab

# SHA-256 of "fsociety-lab:v1:ep2.3:fsociety{legacy_api:sha1_unsalted}"
FLAG_HASH = "536da86cebbbc0bbcf30f6e8201ea56df7c456ef09b2a929e5b70ef98f83c448"

_AUTH_POLICY = {
    "environment": "staging-review",
    "services": {
        "billing": {
            "password_kdf": "argon2id",
            "per_user_salt": True,
            "mfa_required": True,
        },
        "portal": {
            "password_kdf": "scrypt",
            "per_user_salt": True,
            "mfa_required": True,
        },
        "legacy_api": {
            "password_kdf": "sha1_unsalted",
            "per_user_salt": False,
            "mfa_required": False,
        },
        "admin": {
            "password_kdf": "argon2id",
            "per_user_salt": True,
            "mfa_required": True,
        },
    },
}


def _build_artifacts(workspace: Path) -> list[Path]:
    policy_path = workspace / "auth_policy.json"
    policy_path.write_text(json.dumps(_AUTH_POLICY, indent=2) + "\n", encoding="utf-8")

    note_path = workspace / "REVIEW_BRIEF.txt"
    note_path.write_text(
        "CRYPTOGRAPHY DESIGN REVIEW\n"
        "Review auth_policy.json across all four services.\n"
        "Identify the service using an insecure fast/unsalted hash for passwords\n"
        "and report both the service name and its password_kdf setting.\n"
        "Flag format: fsociety{<service>:<password_kdf>}\n",
        encoding="utf-8",
    )
    return [policy_path, note_path]


LAB = Lab(
    id="ep2.3",
    episode="eps2.3_secret-hygiene",
    title="Weak Password KDF Audit",
    category="Crypto",
    difficulty="hard",
    points=225,
    summary="Review service auth configs to catch an unsalted SHA-1 password store.",
    briefing=(
        "Not all hashes are equal. General-purpose hashes like MD5 and SHA-1 are "
        "engineered to run billions of times per second on GPUs — which makes them "
        "catastrophic for storing user passwords, especially without per-user salts."
    ),
    objective=(
        "Inspect auth_policy.json and identify:\n"
        "  1. The service that fails modern password-storage standards.\n"
        "  2. Its exact `password_kdf` value."
    ),
    flag_format="fsociety{<service>:<password_kdf>}",
    flag_hash=FLAG_HASH,
    hints=(
        "Compare `password_kdf`, `per_user_salt`, and `mfa_required` across the four services.",
        "Both `argon2id` and `scrypt` are modern memory-hard KDFs; look for the odd one out.",
        "Format: fsociety{<service>:<password_kdf>}.",
    ),
    takeaways=(
        "Fast, unsalted hashes (MD5, SHA-1, plain SHA-256) are unsafe for passwords; use `argon2id` (preferred), `scrypt`, or `bcrypt` with unique random salts.",
        "Compare stored password digests in constant time (`hmac.compare_digest`) to avoid timing side-channels.",
        "Pair strong KDFs with MFA and progressive migration (re-hash legacy accounts on next successful login).",
    ),
    build_artifacts=_build_artifacts,
)
