"""Command-line entry point for fsociety-lab."""

from __future__ import annotations

import argparse
import sys

from fsociety_lab import __version__
from fsociety_lab.engine import LabEngine
from fsociety_lab.labs import load_all_labs
from fsociety_lab.shell import (
    render_export,
    render_lab_info,
    render_lab_table,
    render_started_lab,
    render_status,
    run_shell,
)
from fsociety_lab.ui import TerminalUI


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fsociety-lab",
        description="Interactive Mr. Robot-inspired Linux & security learning lab.",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output.",
    )
    parser.add_argument(
        "--no-anim",
        action="store_true",
        help="Skip the boot typing animation.",
    )

    sub = parser.add_subparsers(dest="command")

    sub.add_parser("shell", help="Launch the interactive fsociety> shell (default).")

    p_list = sub.add_parser("list", help="List available lab episodes.")
    p_list.add_argument(
        "--season",
        type=int,
        choices=[1, 2, 3, 4],
        help="Filter by season number (1–4).",
    )
    p_list.add_argument(
        "--category",
        help="Filter by category (forensics, crypto, linux, networking, appsec, cloud, ir).",
    )
    p_list.add_argument(
        "--difficulty",
        choices=["easy", "medium", "hard"],
        help="Filter by difficulty level.",
    )
    p_list.add_argument(
        "--status",
        choices=["solved", "unsolved"],
        help="Filter by completion status.",
    )

    p_info = sub.add_parser(
        "info",
        aliases=["show"],
        help="Preview a lab briefing without staging files.",
    )
    p_info.add_argument("lab_id", help="Lab identifier (e.g. ep1.0).")

    sub.add_parser("status", help="Show rank, score, and progress.")

    p_export = sub.add_parser("export", help="Export progress summary as JSON.")
    p_export.add_argument(
        "-o",
        "--output",
        help="Write JSON output to a file instead of stdout.",
    )

    p_start = sub.add_parser("start", help="Stage a lab workspace and show briefing.")
    p_start.add_argument("lab_id", help="Lab identifier (e.g. ep1.0).")

    p_hint = sub.add_parser("hint", help="Reveal the next hint for a lab.")
    p_hint.add_argument("lab_id", help="Lab identifier (e.g. ep1.0).")

    p_submit = sub.add_parser("submit", help="Submit a flag for verification.")
    p_submit.add_argument("lab_id", help="Lab identifier (e.g. ep1.0).")
    p_submit.add_argument("flag", help="Candidate flag (e.g. fsociety{...}).")

    p_reset = sub.add_parser("reset", help="Reset progress and staged lab files.")
    p_reset.add_argument(
        "--yes",
        action="store_true",
        help="Confirm deletion of saved progress and workspace files.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    ui = TerminalUI(
        color=False if args.no_color else None,
        animate=not args.no_anim,
    )
    engine = LabEngine(load_all_labs())

    cmd = args.command or "shell"
    if cmd == "shell":
        return run_shell(engine, ui)
    if cmd == "list":
        render_lab_table(
            engine,
            ui,
            season=args.season,
            category=args.category,
            difficulty=args.difficulty,
            status=args.status,
        )
        return 0
    if cmd in {"info", "show"}:
        lab = engine.get_lab(args.lab_id)
        if lab is None:
            print(ui.red(f"Unknown lab: {args.lab_id}"), file=sys.stderr)
            return 1
        render_lab_info(engine, lab, ui)
        return 0
    if cmd == "status":
        render_status(engine, ui)
        return 0
    if cmd == "export":
        render_export(engine, ui, output=args.output)
        return 0
    if cmd == "start":
        try:
            lab, workspace, files = engine.start_lab(args.lab_id)
        except KeyError as exc:
            print(ui.red(str(exc).strip("'\"")), file=sys.stderr)
            return 1
        render_started_lab(lab, str(workspace), [str(f) for f in files], ui)
        return 0
    if cmd == "hint":
        try:
            num, total, text, cost = engine.reveal_hint(args.lab_id)
        except KeyError as exc:
            print(ui.red(str(exc).strip("'\"")), file=sys.stderr)
            return 1
        cost_note = f" (-{cost} pts)" if cost else ""
        print(ui.badge(f"HINT {num}/{total}{cost_note}", "amber"))
        print(f"  {text}")
        return 0
    if cmd == "submit":
        try:
            result = engine.submit_flag(args.lab_id, args.flag)
        except KeyError as exc:
            print(ui.red(str(exc).strip("'\"")), file=sys.stderr)
            return 1
        if result.correct:
            print(
                ui.badge("GRANTED", "green") + " " + ui.green(result.message, bold=True)
            )
            if result.takeaways:
                print(ui.cyan("\nKey takeaways:", bold=True))
                for item in result.takeaways:
                    print(f"  • {item}")
            return 0
        print(
            ui.badge("DENIED", "red") + " " + ui.red(result.message),
            file=sys.stderr,
        )
        return 1
    if cmd == "reset":
        if not args.yes:
            print(ui.amber("Refusing to wipe state without --yes."), file=sys.stderr)
            return 1
        engine.reset()
        print(ui.green("Progress and staged lab artifacts cleared."))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
