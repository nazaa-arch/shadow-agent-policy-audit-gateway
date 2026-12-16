"""Module entrypoint for `python -m shadow_gateway`."""

import sys

from .cli import run_cli

if __name__ == "__main__":
    raise SystemExit(run_cli(sys.argv[1:]))
