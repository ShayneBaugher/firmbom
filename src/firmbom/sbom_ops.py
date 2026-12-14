"""Moved to ``firmbom.sbomtools.sbom_ops``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import sbom_ops as _moved

sys.modules[__name__] = _moved
