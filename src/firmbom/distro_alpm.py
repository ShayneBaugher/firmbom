"""Moved to ``firmbom.knowledge.distro_alpm``; this module name is kept for callers and is the same module object."""

import sys

from .knowledge import distro_alpm as _moved

sys.modules[__name__] = _moved
