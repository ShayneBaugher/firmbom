"""`python -m firmbom.cli` (kept from when the command line was one module; `python -m firmbom` does the same)."""

import sys

from . import main

sys.exit(main())
