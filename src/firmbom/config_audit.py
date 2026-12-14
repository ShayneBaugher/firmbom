"""Moved to ``firmbom.audit.config_audit``; this module name is kept for callers and is the same module object."""

import sys

from .audit import config_audit as _moved

sys.modules[__name__] = _moved
