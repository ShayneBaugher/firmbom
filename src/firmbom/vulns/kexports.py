"""Moved to ``firmbom.vulns.kernel.kexports``; this module name is kept for callers and is the same module object."""

import sys

from .kernel import kexports as _moved

sys.modules[__name__] = _moved
