"""Moved to ``firmbom.audit.compliance``; this module name is kept for callers and is the same module object."""

import sys

from .audit import compliance as _moved

sys.modules[__name__] = _moved
