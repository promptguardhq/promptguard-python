"""``python -m promptguard verify [--json]``: exit 0 when every check passed, else 1.

The API key and base URL come from ``PROMPTGUARD_API_KEY`` and
``PROMPTGUARD_BASE_URL`` only, so a key never lands in shell history.
"""

import argparse
import json
import sys

from promptguard._verify import verify


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m promptguard")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("verify", help="check that PromptGuard protects this setup")
    command.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)

    try:
        report = verify()
    except ValueError as exc:
        if args.json:
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}) + "\n")
        else:
            sys.stderr.write(f"{exc}\n")
        return 1
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        for check in report["checks"]:
            sys.stdout.write(f"{check['status']}  {check['name']}: {check['detail']}\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
