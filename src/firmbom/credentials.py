"""Moved to ``firmbom.audit.credentials``; this module name is kept for callers and is the same module object."""

import sys

from .audit import credentials as _moved

sys.modules[__name__] = _moved
