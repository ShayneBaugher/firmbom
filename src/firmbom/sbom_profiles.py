"""Moved to ``firmbom.sbomtools.sbom_profiles``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import sbom_profiles as _moved

sys.modules[__name__] = _moved
