"""Which package ecosystem (purl type) a distribution belongs to.

Known-file pack claims are weighed against the distribution an image shows (``known_files.reconcile_claims``); the
analyze layer reads what the image shows (``analyze.distribution.image_ecosystems``). Both use these tables.
"""

from __future__ import annotations

# the package ecosystem (purl type) a distribution's os-release ID (or ID_LIKE) belongs to
ECOSYSTEM_OF_ID = {
    **dict.fromkeys(("debian", "ubuntu", "raspbian", "kali", "linuxmint", "devuan", "pop", "neon", "deepin"), "deb"),
    **dict.fromkeys(("alpine", "postmarketos", "wolfi", "chimera"), "apk"),
    **dict.fromkeys(("fedora", "rhel", "centos", "rocky", "almalinux", "ol", "amzn", "opensuse", "opensuse-leap",
                     "opensuse-tumbleweed", "sles", "suse", "mageia", "photon", "azurelinux", "mariner"), "rpm"),
    **dict.fromkeys(("arch", "archarm", "manjaro", "endeavouros", "cachyos"), "alpm"),
    "openwrt": "opkg", "gentoo": "ebuild",
}
# the distribution package types (not npm, pypi, generic, ...): only these compete with an image's distribution
DISTRO_TYPES = frozenset(ECOSYSTEM_OF_ID.values())
# files whose presence states the ecosystem when there is no os-release
ECOSYSTEM_FILES = (("/etc/debian_version", "deb"), ("/etc/alpine-release", "apk"), ("/etc/openwrt_release", "opkg"),
                   ("/etc/arch-release", "alpm"), ("/etc/redhat-release", "rpm"), ("/etc/gentoo-release", "ebuild"))


def is_package_db_candidate(c) -> bool:
    """A candidate an installed-package database of the image produced."""
    return any(e.method.startswith("package-db") for e in c.evidence)
