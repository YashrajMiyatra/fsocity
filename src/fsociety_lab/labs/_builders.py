"""Reusable deterministic artifact builders for defensive security labs.

Every builder creates safe, offline, RFC-reserved example artifacts inside a
sandboxed workspace directory. No real secrets, exploits, or live targets.
"""

from __future__ import annotations

import csv
import json
import os
import random
from datetime import datetime, timedelta
from pathlib import Path

from fsociety_lab.models import ArtifactBuilder


def json_policy_builder(
    filename: str,
    payload: object,
    ticket_name: str,
    ticket_text: str,
) -> ArtifactBuilder:
    """Write a formatted JSON policy/manifest plus a companion incident brief."""

    def _build(workspace: Path) -> list[Path]:
        data_path = workspace / filename
        data_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        ticket_path = workspace / ticket_name
        ticket_path.write_text(ticket_text.strip() + "\n", encoding="utf-8")
        return [data_path, ticket_path]

    return _build


def config_audit_builder(
    filename: str,
    config_text: str,
    ticket_name: str,
    ticket_text: str,
) -> ArtifactBuilder:
    """Write a config file (with comments/decoys) plus an audit checklist."""

    def _build(workspace: Path) -> list[Path]:
        cfg_path = workspace / filename
        cfg_path.write_text(config_text.strip() + "\n", encoding="utf-8")
        ticket_path = workspace / ticket_name
        ticket_path.write_text(ticket_text.strip() + "\n", encoding="utf-8")
        return [cfg_path, ticket_path]

    return _build


def csv_telemetry_builder(
    filename: str,
    headers: list[str],
    rows: list[list[object]],
    ticket_name: str,
    ticket_text: str,
) -> ArtifactBuilder:
    """Write deterministic CSV telemetry plus a triage brief."""

    def _build(workspace: Path) -> list[Path]:
        csv_path = workspace / filename
        with csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(headers)
            writer.writerows(rows)
        ticket_path = workspace / ticket_name
        ticket_path.write_text(ticket_text.strip() + "\n", encoding="utf-8")
        return [csv_path, ticket_path]

    return _build


def log_events_builder(
    filename: str,
    normal_lines: list[str],
    anomaly_lines: list[str],
    *,
    seed: int,
    ticket_name: str,
    ticket_text: str,
    start_time: datetime | None = None,
    step_seconds: int = 23,
) -> ArtifactBuilder:
    """Interleave normal and anomalous timestamped log lines deterministically."""

    def _build(workspace: Path) -> list[Path]:
        rng = random.Random(seed)
        base = start_time or datetime(2026, 5, 12, 2, 0, 0)
        combined: list[tuple[datetime, str]] = []
        for idx, msg in enumerate(normal_lines):
            ts = base + timedelta(seconds=idx * step_seconds + rng.randint(0, 7))
            combined.append((ts, f"{ts.strftime('%Y-%m-%dT%H:%M:%SZ')} {msg}"))
        offset = len(normal_lines) // 2
        for idx, msg in enumerate(anomaly_lines):
            ts = base + timedelta(seconds=(offset + idx) * step_seconds + 5)
            combined.append((ts, f"{ts.strftime('%Y-%m-%dT%H:%M:%SZ')} {msg}"))
        combined.sort(key=lambda item: item[0])

        log_path = workspace / filename
        log_path.write_text("\n".join(line for _, line in combined) + "\n", encoding="utf-8")
        ticket_path = workspace / ticket_name
        ticket_path.write_text(ticket_text.strip() + "\n", encoding="utf-8")
        return [log_path, ticket_path]

    return _build


def email_header_builder(
    filename: str,
    eml_text: str,
    ticket_name: str,
    ticket_text: str,
) -> ArtifactBuilder:
    """Write a safe sample .eml message with spoofed/legit headers."""

    def _build(workspace: Path) -> list[Path]:
        eml_path = workspace / filename
        eml_path.write_text(eml_text.strip() + "\n", encoding="utf-8")
        ticket_path = workspace / ticket_name
        ticket_path.write_text(ticket_text.strip() + "\n", encoding="utf-8")
        return [eml_path, ticket_path]

    return _build


def encoded_drop_builder(
    filename: str,
    pipeline_label: str,
    encoded_payload: str,
    ticket_text: str,
) -> ArtifactBuilder:
    """Write an obfuscated dead-drop payload and reverse-order instructions."""

    def _build(workspace: Path) -> list[Path]:
        drop_path = workspace / filename
        drop_path.write_text(
            "RECOVERED OBFUSCATION PAYLOAD\n"
            f"Encoding pipeline (applied in order): {pipeline_label}\n"
            f"Payload: {encoded_payload}\n",
            encoding="utf-8",
        )
        ticket_path = workspace / "DECODE_NOTES.txt"
        ticket_path.write_text(ticket_text.strip() + "\n", encoding="utf-8")
        return [drop_path, ticket_path]

    return _build


def perm_tree_builder(
    subdir: str,
    files_with_modes: list[tuple[str, str, int]],
    ticket_name: str,
    ticket_text: str,
) -> ArtifactBuilder:
    """Create a sandboxed directory with exact POSIX file modes via os.chmod."""

    def _build(workspace: Path) -> list[Path]:
        root = workspace / subdir
        root.mkdir(parents=True, exist_ok=True)
        created: list[Path] = []
        for name, content, mode in files_with_modes:
            path = root / name
            path.write_text(content, encoding="utf-8")
            os.chmod(path, mode)
            created.append(path)
        ticket_path = workspace / ticket_name
        ticket_path.write_text(ticket_text.strip() + "\n", encoding="utf-8")
        created.append(ticket_path)
        return created

    return _build
