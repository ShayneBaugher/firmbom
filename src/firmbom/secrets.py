"""Moved to ``firmbom.audit.secrets``; this module name is kept for callers and is the same module object."""

import sys

from .audit import secrets as _moved

sys.modules[__name__] = _moved
