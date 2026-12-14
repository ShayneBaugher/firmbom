"""What the labeler takes from the detection engine (plan step 3.4): the signature database and the readers and
constants compose consults. Every compose module imports them from here, so this file is the one place compose
depends on ``analyze/`` (tests/test_compose_inputs.py); a change to what the labeler needs from detection shows
up here."""

from __future__ import annotations

from ..analyze.changelog import PROPERTY as CHANGELOG_PROPERTY
from ..analyze.changelog import debian_fixed_cves, is_debian_changelog
from ..analyze.detectors import fingerprints
from ..analyze.detectors.binary_meta import module_kind
from ..analyze.detectors.build_paths import TOOLCHAIN_RUNTIME
from ..analyze.detectors.symbol_versions import vkey
from ..analyze.distro_versions import apply as apply_distro_versions
from ..analyze.distro_versions import parse_rpm_debuglink
from ..analyze.licenses import (
    MAX_STATEMENTS,
    binary_copyright_statements,
    copyright_holders,
    copyright_statements,
    detect_licenses,
    is_organization,
    licence_findings,
    merge_statements,
)
from ..analyze.raw_arch import identify_code
from ..analyze.rules import index as _index
from ..analyze.rules.index import (
    RELEASE_FORMAT,
    TIMESTAMP,
    YARA_DETAIL,
    lone_release_bytes,
    oss_signature_names,
    read_entries,
    realname_encodes,
)


def get_database():
    """The signature database the running scan uses (looked up at call time, as before)."""
    return _index.get_database()


__all__ = [
    "CHANGELOG_PROPERTY",
    "MAX_STATEMENTS",
    "RELEASE_FORMAT",
    "TIMESTAMP",
    "TOOLCHAIN_RUNTIME",
    "YARA_DETAIL",
    "apply_distro_versions",
    "binary_copyright_statements",
    "copyright_holders",
    "copyright_statements",
    "debian_fixed_cves",
    "detect_licenses",
    "fingerprints",
    "get_database",
    "identify_code",
    "is_debian_changelog",
    "is_organization",
    "licence_findings",
    "lone_release_bytes",
    "merge_statements",
    "module_kind",
    "oss_signature_names",
    "parse_rpm_debuglink",
    "read_entries",
    "realname_encodes",
    "vkey",
]
