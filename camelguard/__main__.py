"""python -m camelguard — see camelguard.cli for commands and exit codes."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
