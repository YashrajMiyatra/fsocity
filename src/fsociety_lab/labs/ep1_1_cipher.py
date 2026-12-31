"""EP1.1 — Layered Cipher: peel back XOR, ROT13, and Base64 obfuscation."""

from __future__ import annotations

from pathlib import Path

from fsociety_lab.models import Lab

# Plaintext encoded as: UTF-8 -> Base64 -> ROT13 -> XOR(0x2a) -> hex
_PAYLOAD_HEX = (
    "674b6b43661853535b7f531d67601f5d"
    "707e6e4145505b5944616b59455d651a"
    "6118634266197d1f5a7f6e41707e1f13"
)

# SHA-256 of "fsociety-lab:v1:ep1.1:<decoded_flag>"
FLAG_HASH = "c89b1a7cf56337d78d971a657975efe5295cd725fbea212194ffe49eecf679e4"


def _build_artifacts(workspace: Path) -> list[Path]:
    drop_path = workspace / "intercept.txt"
    drop_path.write_text(
        "RECOVERED DEAD-DROP PAYLOAD\n"
        "Source: steel-mountain relay note\n"
        "Pipeline (applied in order): base64 -> rot13 -> xor(key=0x2a) -> hex\n"
        f"Payload: {_PAYLOAD_HEX}\n",
        encoding="utf-8",
    )

    helper_path = workspace / "decode_template.py"
    helper_path.write_text(
        '"""Starter template — fill in the TODO lines to reverse the pipeline."""\n\n'
        "import base64\n"
        "import codecs\n"
        "from pathlib import Path\n\n"
        'raw_text = Path("intercept.txt").read_text(encoding="utf-8")\n'
        'hex_payload = raw_text.split("Payload: ")[1].strip()\n\n'
        "# Step 1: hex -> bytes -> XOR with 0x2a -> ASCII string\n"
        "# step1 = bytes(b ^ 0x2a for b in bytes.fromhex(hex_payload)).decode('ascii')\n\n"
        "# Step 2: reverse ROT13\n"
        "# step2 = codecs.decode(step1, 'rot_13')\n\n"
        "# Step 3: Base64 decode\n"
        "# flag = base64.b64decode(step2).decode('utf-8')\n"
        "# print(flag)\n",
        encoding="utf-8",
    )
    return [drop_path, helper_path]


LAB = Lab(
    id="ep1.1",
    episode="eps1.1_layered-cipher",
    title="Dead-Drop Obfuscation Stack",
    category="Crypto",
    difficulty="easy",
    points=125,
    summary="Reverse a 3-layer Base64, ROT13, and single-byte XOR payload.",
    briefing=(
        "A recovered relay note hides a message behind three classic obfuscation "
        "layers. Knowing how to peel them back — and understanding why they provide "
        "zero real security — is essential for malware triage and security reviews."
    ),
    objective=(
        "Reverse the encoding pipeline in intercept.txt in exact opposite order:\n"
        "  hex -> XOR(0x2a) -> ROT13 -> Base64\n"
        "You can use decode_template.py or your own one-liner."
    ),
    flag_format="fsociety{...}",
    flag_hash=FLAG_HASH,
    hints=(
        "Reverse the pipeline backwards: start by converting hex to bytes with bytes.fromhex().",
        "XOR is its own inverse: (b ^ 0x2a) ^ 0x2a == b. Do that before ROT13.",
        "Uncomment the three lines in decode_template.py and run it with python3.",
    ),
    takeaways=(
        "Base64, ROT13, and single-byte XOR are encoding/obfuscation — never real encryption.",
        "Stacking weak transforms creates obscurity, not confidentiality; anyone with the pipeline recovers plaintext instantly.",
        "For real secrets in transit or at rest, use authenticated encryption (AEAD) such as AES-GCM or ChaCha20-Poly1305.",
    ),
    build_artifacts=_build_artifacts,
)
