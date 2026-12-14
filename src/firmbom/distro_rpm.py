"""Moved to ``firmbom.knowledge.distro_rpm``; this module name is kept for callers and is the same module object."""

import sys

from .knowledge import distro_rpm as _moved

sys.modules[__name__] = _moved
