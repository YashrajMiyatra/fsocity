"""Interactive REPL shell for fsociety-lab."""

from __future__ import annotations

import json
import shlex
import textwrap
from pathlib import Path

from fsociety_lab import __version__
from fsociety_lab.engine import LabEngine
from fsociety_lab.models import Lab
from fsociety_lab.ui import TerminalUI

try:
    import readline
except ImportError:  # pragma: no cover - platform dependent
    readline = None  # type: ignore[assignment]

_COMMANDS = (
    "list",
    "info",
    "show",
    "start",
    "hint",
    "submit",
    "status",
    "export",
    "clear",
    "version",
    "reset",
    "help",
    "exit",
)


def _setup_readline(engine: LabEngine) -> None:
    """Enable tab-completion for commands and lab IDs when readline is available."""
    if readline is None:
        return
    lab_ids = [lab.id for lab in engine.list_labs()]
    lab_cmds = {"info", "show", "start", "hint", "submit"}

    def completer(text: str, state: int) -> str | None:
        buf = readline.get_line_buffer().lstrip()
        tokens = buf.split()
        if not tokens or (len(tokens) == 1 and not buf.endswith(" ")):
            options = [cmd for cmd in _COMMANDS if cmd.startswith(text)]
        elif tokens[0].lower() in lab_cmds:
            options = [lid for lid in lab_ids if lid.startswith(text)]
        else:
            options = []
        return options[state] if state < len(options) else None

    readline.set_completer(completer)
    readline.parse_and_bind("tab: complete")


def render_lab_table(
    engine: LabEngine,
    ui: TerminalUI,
    *,
    season: int | None = None,
    category: str | None = None,
    difficulty: str | None = None,
    status: str | None = None,
) -> None:
    labs = engine.filter_labs(
        season=season,
        category=category,
        difficulty=difficulty,
        status=status,
    )
    if not labs:
        print(ui.amber("No labs match the selected filter."))
        return

    header = (
        f"  {'ID':<8} {'STATUS':<11} {'DIFF':<8} {'PTS':>4}  {'CATEGORY':<12} {'TITLE'}"
    )
    print(ui.cyan(header, bold=True))
    print(ui.rule(width=76))
    for lab in labs:
        prog = engine.state.labs.get(lab.id)
        if prog and prog.solved:
            status_label = ui.green("CLEARED    ", bold=True)
        elif prog and prog.attempts > 0:
            status_label = ui.amber("ACTIVE     ")
        else:
            status_label = ui.dim("LOCKED     ")

        diff_color = (
            ui.green(f"{lab.difficulty:<8}")
            if lab.difficulty == "easy"
            else ui.amber(f"{lab.difficulty:<8}")
            if lab.difficulty == "medium"
            else ui.red(f"{lab.difficulty:<8}")
        )
        print(
            f"  {ui.cyan(f'{lab.id:<8}')} {status_label} {diff_color} {lab.points:>4}  "
            f"{ui.dim(f'{lab.category:<12}')} {lab.title}"
        )


def render_lab_info(engine: LabEngine, lab: Lab, ui: TerminalUI) -> None:
    prog = engine.state.labs.get(lab.id)
    solved = bool(prog and prog.solved)
    status_badge = ui.badge("CLEARED", "green") if solved else ui.badge("OPEN", "cyan")

    print()
    print(f"{status_badge} {ui.cyan(lab.episode)} — {ui.green(lab.title, bold=True)}")
    print(ui.rule(width=72))
    print(
        f"  {ui.amber('Category:')}   {lab.category}   "
        f"{ui.amber('Difficulty:')} {lab.difficulty}   "
        f"{ui.amber('Points:')} {lab.points}"
    )
    if prog:
        print(
            f"  {ui.amber('Attempts:')}   {prog.attempts}   "
            f"{ui.amber('Hints used:')} {prog.hints_revealed}/{len(lab.hints)}   "
            f"{ui.amber('Earned:')} {prog.awarded_points}"
        )
    print()
    print(f"{ui.amber('Briefing:')}")
    print(textwrap.fill(lab.briefing, width=72, initial_indent="  ", subsequent_indent="  "))
    print()
    print(f"{ui.amber('Objective:')}")
    for line in lab.objective.splitlines():
        print(f"  {line}")
    print()
    print(f"{ui.amber('Flag format:')} {ui.cyan(lab.flag_format)}")
    if solved and lab.takeaways:
        print(ui.cyan("\nKey takeaways:", bold=True))
        for item in lab.takeaways:
            print(f"  • {item}")
    print()


def render_status(engine: LabEngine, ui: TerminalUI) -> None:
    print(ui.rule(width=64))
    print(f"  {ui.cyan('Rank:')}      {ui.green(engine.rank, bold=True)}")
    print(
        f"  {ui.cyan('Score:')}     {ui.green(str(engine.total_score), bold=True)}"
        f" / {engine.max_score}"
    )
    print(
        f"  {ui.cyan('Overall:')}   {ui.progress_bar(engine.solved_count, len(engine.list_labs()))}"
    )
    print()
    for season, solved, total, score, max_pts in engine.season_summary():
        bar = ui.progress_bar(solved, total, width=16)
        print(
            f"  {ui.cyan(f'Season {season}:')}  {bar}  "
            f"{ui.dim(f'{score:>4}/{max_pts} pts')}"
        )
    print()
    print(f"  {ui.cyan('Lab Home:')}  {ui.dim(str(engine.home))}")
    print(ui.rule(width=64))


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


def render_export(engine: LabEngine, ui: TerminalUI, output: str | None = None) -> None:
    payload = json.dumps(engine.export_progress(), indent=2) + "\n"
    if output:
        out_path = Path(output).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
        print(ui.green(f"Exported progress report to {out_path}"))
    else:
        print(payload, end="")


def print_help(ui: TerminalUI) -> None:
    commands = [
        ("list [s1-s4|category]", "List labs (filter by season s1–s4 or category)"),
        ("info <id>", "Preview a lab's briefing & objective without staging files"),
        ("start <id>", "Stage lab files and display the mission briefing"),
        ("hint <id>", "Reveal the next hint (-25 pts if unsolved)"),
        ("submit <id> <flag>", "Verify a flag and record your score"),
        ("status", "Display rank, score, and progress bar"),
        ("export [file.json]", "Export progress summary as JSON"),
        ("clear", "Clear the terminal screen"),
        ("version", "Print fsociety-lab version"),
        ("reset --yes", "Wipe saved progress and staged lab files"),
        ("help", "Show this command reference"),
        ("exit", "Leave the interactive shell"),
    ]
    print(ui.cyan("Commands:", bold=True))
    for cmd, desc in commands:
        print(f"  {ui.amber(f'{cmd:<22}')} {desc}")


def _handle_command(parts: list[str], engine: LabEngine, ui: TerminalUI) -> bool:
    """Execute one REPL command. Return False to exit the shell."""
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd in {"exit", "quit", "q"}:
        print(ui.dim("goodbye, friend."))
        return False

    if cmd == "help":
        print_help(ui)
    elif cmd == "version":
        print(f"fsociety-lab v{__version__}")
    elif cmd == "clear":
        print("\033[2J\033[H", end="")
    elif cmd == "list":
        if len(args) > 1:
            print(ui.amber("Usage: list [s1|s2|s3|s4|category]"))
        elif args and args[0].lower() in {"s1", "s2", "s3", "s4"}:
            render_lab_table(engine, ui, season=int(args[0][1]))
        else:
            render_lab_table(engine, ui, category=args[0] if args else None)
    elif cmd in {"info", "show"}:
        if len(args) != 1:
            print(ui.amber(f"Usage: {cmd} <lab_id>"))
        else:
            lab = engine.get_lab(args[0])
            if lab is None:
                print(ui.red(f"Unknown lab: {args[0]}"))
            else:
                render_lab_info(engine, lab, ui)
    elif cmd == "status":
        render_status(engine, ui)
    elif cmd == "export":
        if len(args) > 1:
            print(ui.amber("Usage: export [output.json]"))
        else:
            render_export(engine, ui, output=args[0] if args else None)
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
                    print(
                        ui.badge("GRANTED", "green")
                        + " "
                        + ui.green(result.message, bold=True)
                    )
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
    _setup_readline(engine)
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
