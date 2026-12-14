"""`python -m firmbom` runs the command line (the same as the `firmbom` command)."""

import sys

from .cli import main

sys.exit(main())
