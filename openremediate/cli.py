import argparse
import json
import subprocess
import sys
from pathlib import Path

from .bundle import add_replay_arguments, replay, validate_command
from .context import add_context_arguments, build_context
from .proposal import add_proposal_arguments, propose
from .scanner import scan
from .validation import add_validation_arguments


def main():
    parser = argparse.ArgumentParser(prog="openremediate")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="Scan an authorized local directory")
    scan_parser.add_argument("path", type=Path)
    context_parser = commands.add_parser("context", help="Read committed source for a finding")
    add_context_arguments(context_parser)
    proposal_parser = commands.add_parser("propose", help="Generate a patch proposal from saved context")
    add_proposal_arguments(proposal_parser)
    validation_parser = commands.add_parser("validate", help="Replay a saved patch and behavior check")
    add_validation_arguments(validation_parser)
    replay_parser = commands.add_parser("replay", help="Verify and rerun a saved validation bundle")
    add_replay_arguments(replay_parser)
    args = parser.parse_args()
    exit_code = 0

    try:
        if args.command == "validate":
            report, exit_code = validate_command(args)
        elif args.command == "replay":
            report, exit_code = replay(args)
        elif args.command == "propose":
            report = propose(args)
        else:
            target = args.path.resolve()
            command_parser = {"scan": scan_parser, "context": context_parser}[args.command]
            if not target.is_dir():
                command_parser.error(f"expected an existing local directory: {target}")
            report = scan(target) if args.command == "scan" else build_context(target, args)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print(f"{args.command.capitalize()} failed: {error}", file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
