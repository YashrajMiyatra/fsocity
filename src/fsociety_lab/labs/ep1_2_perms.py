"""EP1.2 — Linux Permissions: spot a world-writable cron script."""

from __future__ import annotations

import os
from pathlib import Path

from fsociety_lab.models import Lab

# SHA-256 of "fsociety-lab:v1:ep1.2:fsociety{backup_sync.sh:0777}"
FLAG_HASH = "616b79407a90469f02f7619d7b28081a4b7ce7e263aa46c8a551de16531ed34f"


def _write_with_mode(path: Path, content: str, mode: int) -> Path:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)
    return path


def _build_artifacts(workspace: Path) -> list[Path]:
    root = workspace / "etc_mock"
    root.mkdir(parents=True, exist_ok=True)

    files = [
        _write_with_mode(
            root / "sshd_config",
            "PasswordAuthentication no\nPermitRootLogin no\n",
            0o644,
        ),
        _write_with_mode(
            root / "db_credentials.env",
            "# Placeholder only — never commit real secrets.\nDB_HOST=10.20.0.15\n",
            0o600,
        ),
        _write_with_mode(
            root / "healthcheck.sh",
            "#!/usr/bin/env bash\ncurl -fsS http://127.0.0.1:8080/health || exit 1\n",
            0o755,
        ),
        _write_with_mode(
            root / "audit.rules",
            "-w /etc/passwd -p wa -k identity\n",
            0o640,
        ),
        _write_with_mode(
            root / "backup_sync.sh",
            "#!/usr/bin/env bash\n# Scheduled nightly by root cron!\necho 'Syncing archive...'\n",
            0o777,
        ),
    ]

    note = workspace / "AUDIT_TASK.txt"
    note.write_text(
        "LINUX PERMISSIONS AUDIT\n"
        "Inspect the files inside ./etc_mock/.\n"
        "One file is world-writable and executable — a classic privilege escalation risk\n"
        "when triggered by root's cron daemon.\n"
        "Flag format: fsociety{<filename>:<octal_mode>}  (e.g. fsociety{app.sh:0755})\n",
        encoding="utf-8",
    )
    files.append(note)
    return files


LAB = Lab(
    id="ep1.2",
    episode="eps1.2_posix-perms",
    title="World-Writable Cron Trap",
    category="Linux",
    difficulty="medium",
    points=175,
    summary="Audit POSIX file modes to catch a dangerous 0777 script.",
    briefing=(
        "A nightly root cron job executes scripts from a shared ops directory. "
        "If an unprivileged user can modify a script that root runs, they gain "
        "root code execution. Audit the staged directory and report the culprit."
    ),
    objective=(
        "Inspect the file modes inside etc_mock/ and identify:\n"
        "  1. The filename that is writable by 'others' (world-writable).\n"
        "  2. Its 4-digit octal permission mode (e.g. 0644, 0755, 0777)."
    ),
    flag_format="fsociety{<filename>:<octal_mode>}",
    flag_hash=FLAG_HASH,
    hints=(
        "List files with symbolic permissions:\n  ls -la etc_mock/",
        "Look for a script ending in 'rwxrwxrwx' — or run:\n  stat -c '%a %n' etc_mock/*",
        "Remember the leading zero in the 4-digit octal mode: fsociety{<file>:0<mode>}.",
    ),
    takeaways=(
        "POSIX permission triplets map to owner/group/other: r=4, w=2, x=1 (so rwx=7, r-x=5, rw-=6).",
        "World-writable scripts executed by cron or systemd are a classic local privilege escalation vector.",
        "Apply least privilege: 0600 for secrets, 0644 for public configs, 0755 (or 0750) for scripts.",
    ),
    build_artifacts=_build_artifacts,
)
