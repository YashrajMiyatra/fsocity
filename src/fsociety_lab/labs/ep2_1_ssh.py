"""EP2.1 — SSH Hardening Audit: catch an active insecure directive."""

from __future__ import annotations

from pathlib import Path

from fsociety_lab.models import Lab

# SHA-256 of "fsociety-lab:v1:ep2.1:fsociety{PermitEmptyPasswords:yes}"
FLAG_HASH = "8f8d53d0263670f00ae238bf5f7836b8cd053652c1042a772184383227055bd6"

_SSHD_SAMPLE = """# Hardened OpenSSH server configuration (lab sample)
Port 2222
Protocol 2

# Authentication hardening
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
#PasswordAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
PermitEmptyPasswords yes

# Forwarding & session controls
X11Forwarding no
AllowTcpForwarding no
PermitTunnel no
ClientAliveInterval 300
ClientAliveCountMax 2
UsePAM yes
Subsystem sftp /usr/lib/openssh/sftp-server
"""


def _build_artifacts(workspace: Path) -> list[Path]:
    cfg_path = workspace / "sshd_config.sample"
    cfg_path.write_text(_SSHD_SAMPLE, encoding="utf-8")

    note_path = workspace / "HARDENING_CHECKLIST.txt"
    note_path.write_text(
        "SSH CONFIGURATION AUDIT\n"
        "Inspect sshd_config.sample carefully — ignore commented lines starting with '#'.\n"
        "Find the single active directive that dangerously weakens authentication.\n"
        "Flag format: fsociety{<DirectiveName>:<value>}\n",
        encoding="utf-8",
    )
    return [cfg_path, note_path]


LAB = Lab(
    id="ep2.1",
    episode="eps2.1_ssh-hardening",
    title="Bastion SSH Config Drift",
    category="Linux",
    difficulty="medium",
    points=200,
    summary="Spot a dangerous uncommented directive hidden in sshd_config.",
    briefing=(
        "A compliance scan flagged configuration drift on the staging bastion's "
        "OpenSSH daemon. Reviewers often glance past risky lines mixed with "
        "commented defaults — strip comments and inspect every active directive."
    ),
    objective=(
        "Audit sshd_config.sample (ignoring lines beginning with '#') and find "
        "the active authentication directive that must be set to 'no'."
    ),
    flag_format="fsociety{<DirectiveName>:<value>}",
    flag_hash=FLAG_HASH,
    hints=(
        "Strip comments and blank lines first:\n  grep -vE '^\\s*(#|$)' sshd_config.sample",
        "Check every authentication line ending in 'yes' — is allowing empty passwords safe?",
        "Preserve exact capitalization: fsociety{<Directive>:<value>}.",
    ),
    takeaways=(
        "Always filter out `#` comments during config audits so decoy comments don't hide real active settings.",
        "`PermitEmptyPasswords no`, `PasswordAuthentication no`, and `PermitRootLogin no` form the baseline for exposed SSH bastions.",
        "Validate edits before reload using `sshd -t` and keep a separate session open to avoid locking yourself out.",
    ),
    build_artifacts=_build_artifacts,
)
