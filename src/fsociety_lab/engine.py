"""Core lab runner logic: hashing, scoring, rank progression, and verification."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone
from pathlib import Path

from fsociety_lab.models import Lab, SubmitResult, UserState
from fsociety_lab.storage import (
    get_lab_home,
    get_workspace_dir,
    load_state,
    reset_all,
    save_state,
)

SALT_PREFIX = "fsociety-lab:v1"

RANKS: tuple[tuple[int, str], ...] = (
    (0, "lurker"),
    (100, "script-kiddie"),
    (250, "analyst"),
    (400, "operator"),
    (600, "fsociety"),
)


def hash_flag(lab_id: str, flag: str) -> str:
    """Compute a domain-separated SHA-256 hex digest for a lab flag."""
    normalized = flag.strip()
    salted = f"{SALT_PREFIX}:{lab_id}:{normalized}".encode("utf-8")
    return hashlib.sha256(salted).hexdigest()


def verify_flag(lab: Lab, candidate: str) -> bool:
    """Compare candidate flag digest using constant-time comparison."""
    candidate_hash = hash_flag(lab.id, candidate)
    return hmac.compare_digest(candidate_hash, lab.flag_hash)


def compute_rank(score: int) -> str:
    """Return the operator rank title for the given score."""
    current = RANKS[0][1]
    for threshold, title in RANKS:
        if score >= threshold:
            current = title
    return current


class LabEngine:
    """Coordinates lab lookup, artifact staging, hints, and submissions."""

    def __init__(self, labs: list[Lab], home: Path | None = None) -> None:
        self._labs: dict[str, Lab] = {lab.id: lab for lab in labs}
        self._order: list[str] = [lab.id for lab in labs]
        self.home: Path = (home or get_lab_home()).resolve()
        self.state: UserState = load_state(self.home)

    def list_labs(self) -> list[Lab]:
        return [self._labs[lab_id] for lab_id in self._order]

    def get_lab(self, lab_id: str) -> Lab | None:
        return self._labs.get(lab_id.strip().lower())

    @property
    def max_score(self) -> int:
        return sum(lab.points for lab in self._labs.values())

    @property
    def total_score(self) -> int:
        return self.state.total_score

    @property
    def solved_count(self) -> int:
        return self.state.solved_count

    @property
    def rank(self) -> str:
        return compute_rank(self.total_score)

    def start_lab(self, lab_id: str) -> tuple[Lab, Path, list[Path]]:
        """Stage a lab's sandboxed artifacts and return (lab, workspace_dir, files)."""
        lab = self.get_lab(lab_id)
        if lab is None:
            raise KeyError(f"Unknown lab: {lab_id}")
        workspace = get_workspace_dir(lab.id, self.home)
        workspace.mkdir(parents=True, exist_ok=True)
        files = lab.build_artifacts(workspace)
        return lab, workspace, files

    def reveal_hint(self, lab_id: str) -> tuple[int, int, str, int]:
        """Reveal the next hint for a lab.

        Returns (hint_number, total_hints, hint_text, remaining_penalty_cost).
        """
        lab = self.get_lab(lab_id)
        if lab is None:
            raise KeyError(f"Unknown lab: {lab_id}")
        progress = self.state.get_lab(lab.id)
        total = len(lab.hints)
        if total == 0:
            return 0, 0, "No hints available for this lab.", 0
        if progress.hints_revealed < total:
            progress.hints_revealed += 1
            save_state(self.state, self.home)
            cost = lab.hint_cost if not progress.solved else 0
        else:
            cost = 0
        idx = progress.hints_revealed - 1
        return progress.hints_revealed, total, lab.hints[idx], cost

    def submit_flag(self, lab_id: str, candidate: str) -> SubmitResult:
        """Validate a flag submission and persist score/progress."""
        lab = self.get_lab(lab_id)
        if lab is None:
            raise KeyError(f"Unknown lab: {lab_id}")

        progress = self.state.get_lab(lab.id)
        if progress.solved:
            return SubmitResult(
                lab_id=lab.id,
                correct=True,
                already_solved=True,
                awarded_points=0,
                total_score=self.total_score,
                message=f"{lab.id} is already compromised. Move to the next target.",
                takeaways=lab.takeaways,
            )

        progress.attempts += 1
        if not verify_flag(lab, candidate):
            save_state(self.state, self.home)
            return SubmitResult(
                lab_id=lab.id,
                correct=False,
                already_solved=False,
                awarded_points=0,
                total_score=self.total_score,
                message="Access denied. Flag digest mismatch.",
            )

        penalty = progress.hints_revealed * lab.hint_cost
        awarded = max(lab.points // 2, lab.points - penalty)
        progress.solved = True
        progress.awarded_points = awarded
        progress.solved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        save_state(self.state, self.home)
        return SubmitResult(
            lab_id=lab.id,
            correct=True,
            already_solved=False,
            awarded_points=awarded,
            total_score=self.total_score,
            message=f"Access granted. +{awarded} pts ({lab.episode} cleared).",
            takeaways=lab.takeaways,
        )

    def reset(self) -> None:
        reset_all(self.home)
        self.state = UserState()
