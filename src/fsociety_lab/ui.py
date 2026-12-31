"""Pure-stdlib ANSI terminal UI helpers with NO_COLOR and TTY awareness."""

from __future__ import annotations

import os
import sys
import time

BANNER = r"""
   __                _      _              _       _
  / _|___  ___   ___(_) ___| |_ _   _     | | __ _| |__
 | |_/ __|/ _ \ / __| |/ _ \ __| | | |____| |/ _` | '_ \
 |  _\__ \ (_) | (__| |  __/ |_| |_| |____| | (_| | |_) |
 |_| |___/\___/ \___|_|\___|\__|\__, |    |_|\__,_|_.__/
                                |___/
""".strip("\n")

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[38;5;46m"
DARK_GREEN = "\033[38;5;34m"
RED = "\033[38;5;196m"
AMBER = "\033[38;5;214m"
CYAN = "\033[38;5;51m"
GRAY = "\033[38;5;244m"


def supports_color() -> bool:
    """Respect the NO_COLOR spec and only emit ANSI escapes to a real TTY."""
    if os.environ.get("NO_COLOR") is not None:
        return False
    term = os.environ.get("TERM", "")
    if term == "dumb":
        return False
    return sys.stdout.isatty()


class TerminalUI:
    """Lightweight themed console renderer."""

    def __init__(self, color: bool | None = None, animate: bool = True) -> None:
        self.color = supports_color() if color is None else color
        self.animate = animate and sys.stdout.isatty()

    def style(self, text: str, *codes: str) -> str:
        if not self.color or not codes:
            return text
        return f"{''.join(codes)}{text}{RESET}"

    def green(self, text: str, bold: bool = False) -> str:
        return self.style(text, BOLD, GREEN) if bold else self.style(text, GREEN)

    def red(self, text: str, bold: bool = False) -> str:
        return self.style(text, BOLD, RED) if bold else self.style(text, RED)

    def amber(self, text: str, bold: bool = False) -> str:
        return self.style(text, BOLD, AMBER) if bold else self.style(text, AMBER)

    def cyan(self, text: str, bold: bool = False) -> str:
        return self.style(text, BOLD, CYAN) if bold else self.style(text, CYAN)

    def dim(self, text: str) -> str:
        return self.style(text, GRAY)

    def badge(self, label: str, tone: str = "green") -> str:
        text = f"[{label}]"
        if tone == "red":
            return self.red(text, bold=True)
        if tone == "amber":
            return self.amber(text, bold=True)
        if tone == "cyan":
            return self.cyan(text, bold=True)
        if tone == "dim":
            return self.dim(text)
        return self.green(text, bold=True)

    def type_line(self, text: str, delay: float = 0.014) -> None:
        if not self.animate:
            print(text)
            return
        for ch in text:
            sys.stdout.write(ch)
            sys.stdout.flush()
            time.sleep(delay)
        sys.stdout.write("\n")
        sys.stdout.flush()

    def progress_bar(self, current: int, total: int, width: int = 24) -> str:
        ratio = 0.0 if total <= 0 else min(1.0, max(0.0, current / total))
        filled = int(round(ratio * width))
        bar = "█" * filled + "░" * (width - filled)
        pct = int(round(ratio * 100))
        return f"{self.green(bar)} {pct:3d}% ({current}/{total})"

    def rule(self, char: str = "─", width: int = 72) -> str:
        return self.dim(char * width)

    def print_boot(self, version: str, solved: int, total: int, rank: str) -> None:
        print(self.green(BANNER, bold=True))
        print(self.rule())
        self.type_line(self.green("> hello, friend.", bold=True), delay=0.025)
        if self.animate:
            time.sleep(0.15)
        print(
            self.dim(f"  v{version}  |  defensive security training lab  |  ")
            + self.cyan(f"rank: {rank}")
            + self.dim("  |  ")
            + self.green(f"{solved}/{total} cleared")
        )
        print(self.rule())
        print(
            self.dim("  Type ")
            + self.amber("help")
            + self.dim(" for commands, ")
            + self.amber("list")
            + self.dim(" to view episodes, or ")
            + self.amber("exit")
            + self.dim(" to leave.\n")
        )
