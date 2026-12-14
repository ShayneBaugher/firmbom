"""Moved to ``firmbom.vulns.kernel.since``; this module name is kept for callers and is the same module object."""

import sys

from .kernel import since as _moved

sys.modules[__name__] = _moved
