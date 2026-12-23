# git_hooks/scan_staged.py
# Entry point used by the pre-commit hook.
# Exit code 0 = allow the commit, 1 = block it.

import os
import sys

# Make the project's "scanner" and "config" modules importable.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from scanner.staged_scanner import (
    GitError, build_hook_response, get_block_level, scan_staged_changes,
)


def main():
    # Never crash because of an unusual character in a file name.
    sys.stdout.reconfigure(errors="replace")
    sys.stderr.reconfigure(errors="replace")

    try:
        level = get_block_level()
        result = scan_staged_changes()
        exit_code, message, use_stderr = build_hook_response(result, level)
    except GitError as error:
        print(f"Secret scan could not run: {error}", file=sys.stderr)
        print("Commit stopped for safety. To skip the check: git commit --no-verify",
              file=sys.stderr)
        return 1
    except Exception as error:                       # fail closed on any unexpected problem
        print(f"Secret scan failed unexpectedly ({type(error).__name__}).", file=sys.stderr)
        print("Commit stopped for safety. To skip the check: git commit --no-verify",
              file=sys.stderr)
        return 1

    stream = sys.stderr if use_stderr else sys.stdout
    print(message, file=stream)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
