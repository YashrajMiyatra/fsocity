"""Core data models for fsociety-lab."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Literal

Difficulty = Literal["easy", "medium", "hard"]

ArtifactBuilder = Callable[[Path], list[Path]]


@dataclass(frozen=True)
class Lab:
    """Immutable definition of a single security learning lab."""

    id: str
    episode: str
    title: str
    category: str
    difficulty: Difficulty
    points: int
    summary: str
    briefing: str
    objective: str
    flag_format: str
    flag_hash: str
    hints: tuple[str, ...]
    takeaways: tuple[str, ...]
    build_artifacts: ArtifactBuilder
    hint_cost: int = 25


@dataclass
class LabProgress:
    """Mutable per-lab state persisted for a learner."""

    solved: bool = False
    attempts: int = 0
    hints_revealed: int = 0
    awarded_points: int = 0
    solved_at: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "solved": self.solved,
            "attempts": self.attempts,
            "hints_revealed": self.hints_revealed,
            "awarded_points": self.awarded_points,
            "solved_at": self.solved_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> LabProgress:
        return cls(
            solved=bool(data.get("solved", False)),
            attempts=int(data.get("attempts", 0)),
            hints_revealed=int(data.get("hints_revealed", 0)),
            awarded_points=int(data.get("awarded_points", 0)),
            solved_at=(
                str(data["solved_at"]) if data.get("solved_at") is not None else None
            ),
        )


@dataclass
class UserState:
    """Root persisted state schema for the lab runner."""

    version: int = 1
    labs: dict[str, LabProgress] = field(default_factory=dict)

    def get_lab(self, lab_id: str) -> LabProgress:
        if lab_id not in self.labs:
            self.labs[lab_id] = LabProgress()
        return self.labs[lab_id]

    @property
    def total_score(self) -> int:
        return sum(entry.awarded_points for entry in self.labs.values())

    @property
    def solved_count(self) -> int:
        return sum(1 for entry in self.labs.values() if entry.solved)

    def to_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "labs": {lab_id: entry.to_dict() for lab_id, entry in self.labs.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> UserState:
        raw_labs = data.get("labs", {})
        labs: dict[str, LabProgress] = {}
        if isinstance(raw_labs, dict):
            for lab_id, entry in raw_labs.items():
                if isinstance(entry, dict):
                    labs[str(lab_id)] = LabProgress.from_dict(entry)
        return cls(version=int(data.get("version", 1)), labs=labs)


@dataclass(frozen=True)
class SubmitResult:
    """Outcome of submitting a flag for verification."""

    lab_id: str
    correct: bool
    already_solved: bool
    awarded_points: int
    total_score: int
    message: str
    takeaways: tuple[str, ...] = ()
