"""Interactive REPL shell for fsociety-lab."""

from __future__ import annotations

import shlex
import textwrap

from fsociety_lab import __version__
from fsociety_lab.engine import LabEngine
from fsociety_lab.models import Lab
from fsociety_lab.ui import TerminalUI


def render_lab_table(engine: LabEngine, ui: TerminalUI) -> None:
    labs = engine.list_labs()
    if not labs:
        print(ui.amber("No labs registered yet."))
        return

    header = (
        f"  {'ID':<8} {'STATUS':<11} {'DIFF':<8} {'PTS':>4}  {'CATEGORY':<12} {'TITLE'}"
    )
    print(ui.cyan(header, bold=True))
    print(ui.rule(width=76))
    for lab in labs:
        prog = engine.state.labs.get(lab.id)
        if prog and prog.solved:
            status = ui.green("CLEARED    ", bold=True)
        elif prog and prog.attempts > 0:
            status = ui.amber("ACTIVE     ")
        else:
            status = ui.dim("LOCKED     ")

        diff_color = (
            ui.green(f"{lab.difficulty:<8}")
            if lab.difficulty == "easy"
            else ui.amber(f"{lab.difficulty:<8}")
            if lab.difficulty == "medium"
            else ui.red(f"{lab.difficulty:<8}")
        )
        print(
            f"  {ui.cyan(f'{lab.id:<8}')} {status} {diff_color} {lab.points:>4}  "
            f"{ui.dim(f'{lab.category:<12}')} {lab.title}"
        )


def render_status(engine: LabEngine, ui: TerminalUI) -> None:
    print(ui.rule(width=60))
    print(f"  {ui.cyan('Rank:')}      {ui.green(engine.rank, bold=True)}")
    print(
        f"  {ui.cyan('Score:')}     {ui.green(str(engine.total_score), bold=True)}"
        f" / {engine.max_score}"
    )
    print(
        f"  {ui.cyan('Progress:')}  {ui.progress_bar(engine.solved_count, len(engine.list_labs()))}"
    )
    print(f"  {ui.cyan('Lab Home:')}  {ui.dim(str(engine.home))}")
    print(ui.rule(width=60))


def render_started_lab(lab: Lab, workspace: str, files: list[str], ui: TerminalUI) -> None:
    print()
    print(ui.badge(lab.episode, "cyan") + " " + ui.green(lab.title, bold=True))
    print(ui.rule(width=72))
    print(f"{ui.amber('Briefing:')}")
    print(textwrap.fill(lab.briefing, width=72, initial_indent="  ", subsequent_indent="  "))
    print()
    print(f"{ui.amber('Objective:')}")
    for line in lab.objective.splitlines():
        print(f"  {line}")
    print()
    print(f"{ui.amber('Flag format:')} {ui.cyan(lab.flag_format)}")
    print(f"{ui.amber('Workspace:')}   {ui.green(workspace)}")
    print(f"{ui.amber('Artifacts:')}")
    for file_path in files:
        print(f"  - {file_path}")
    print()
    print(
        ui.dim("  Tip: open another terminal to inspect those files, then run ")
        + ui.amber(f"submit {lab.id} fsociety{{...}}")
        + ui.dim(" or ")
        + ui.amber(f"hint {lab.id}")
        + ui.dim(".")
    )
    print()


def print_help(ui: TerminalUI) -> None:
    commands = [
        ("list", "Show all available security lab episodes"),
        ("start <id>", "Stage lab files and display the mission briefing"),
        ("hint <id>", "Reveal the next hint (-25 pts if unsolved)"),
        ("submit <id> <flag>", "Verify a flag and record your score"),
        ("status", "Display rank, score, and progress bar"),
        ("reset --yes", "Wipe saved progress and staged lab files"),
        ("help", "Show this command reference"),
        ("exit", "Leave the interactive shell"),
    ]
    print(ui.cyan("Commands:", bold=True))
    for cmd, desc in commands:
        print(f"  {ui.amber(f'{cmd:<20}')} {desc}")


def _handle_command(parts: list[str], engine: LabEngine, ui: TerminalUI) -> bool:
    """Execute one REPL command. Return False to exit the shell."""
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd in {"exit", "quit", "q"}:
        print(ui.dim("goodbye, friend."))
        return False

    if cmd == "help":
        print_help(ui)
    elif cmd == "list":
        render_lab_table(engine, ui)
    elif cmd == "status":
        render_status(engine, ui)
    elif cmd == "start":
        if len(args) != 1:
            print(ui.amber("Usage: start <lab_id>"))
        else:
            try:
                lab, workspace, files = engine.start_lab(args[0])
                render_started_lab(lab, str(workspace), [str(f) for f in files], ui)
            except KeyError as exc:
                print(ui.red(str(exc).strip("'\"")))
    elif cmd == "hint":
        if len(args) != 1:
            print(ui.amber("Usage: hint <lab_id>"))
        else:
            try:
                num, total, text, cost = engine.reveal_hint(args[0])
                cost_note = f" (-{cost} pts)" if cost else ""
                print(ui.badge(f"HINT {num}/{total}{cost_note}", "amber"))
                print(f"  {text}")
            except KeyError as exc:
                print(ui.red(str(exc).strip("'\"")))
    elif cmd == "submit":
        if len(args) != 2:
            print(ui.amber("Usage: submit <lab_id> <flag>"))
        else:
            try:
                result = engine.submit_flag(args[0], args[1])
                if result.correct:
                    print(ui.badge("GRANTED", "green") + " " + ui.green(result.message, bold=True))
                    if result.takeaways:
                        print(ui.cyan("\nKey takeaways:", bold=True))
                        for item in result.takeaways:
                            print(f"  • {item}")
                else:
                    print(ui.badge("DENIED", "red") + " " + ui.red(result.message))
            except KeyError as exc:
                print(ui.red(str(exc).strip("'\"")))
    elif cmd == "reset":
        if args == ["--yes"]:
            engine.reset()
            print(ui.green("Progress and staged lab artifacts cleared."))
        else:
            print(ui.amber("This deletes all progress and lab files. Run: reset --yes"))
    else:
        print(ui.red(f"Unknown command: {cmd}") + ui.dim(" (type 'help')"))

    return True


def run_shell(engine: LabEngine, ui: TerminalUI) -> int:
    """Start the interactive fsociety-lab REPL."""
    ui.print_boot(__version__, engine.solved_count, len(engine.list_labs()), engine.rank)
    prompt = ui.green("fsociety", bold=True) + ui.dim("> ")

    while True:
        try:
            raw = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            print(ui.dim("goodbye, friend."))
            return 0

        if not raw:
            continue

        try:
            parts = shlex.split(raw)
        except ValueError as exc:
            print(ui.red(f"Parse error: {exc}"))
            continue

        if not _handle_command(parts, engine, ui):
            return 0
