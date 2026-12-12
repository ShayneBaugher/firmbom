"""The two records every check shares: what a check says (Step) and what it may look at (Facts)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

LAYERS = ("relevant", "environment", "built", "configured")
RESULTS = ("applies", "does_not_apply", "unknown")
# CycloneDX justifications a step may give
JUSTIFICATIONS = ("code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency",
                  "requires_environment", "protected_by_compiler", "protected_at_runtime",
                  "protected_at_perimeter", "protected_by_mitigating_control")


@dataclass(frozen=True)
class Step:
    """One check's answer for one finding."""
    layer: str
    check: str
    result: str
    detail: str  # one sentence a reviewer can verify
    justification: str | None = None  # set exactly when the result is does_not_apply
    evidence: tuple[tuple[str, str], ...] = ()  # (kind, value): ("file", path), ("source", path), ("option", ...)

    def __post_init__(self) -> None:
        if self.layer not in LAYERS or self.result not in RESULTS:
            raise ValueError(f"step {self.check}: layer {self.layer!r}, result {self.result!r}")
        if (self.result == "does_not_apply") != (self.justification is not None):
            raise ValueError(f"step {self.check}: a justification goes with does_not_apply, and only with it")
        if self.justification is not None and self.justification not in JUSTIFICATIONS:
            raise ValueError(f"step {self.check}: justification {self.justification!r}")
        if not self.detail:
            raise ValueError(f"step {self.check}: a step needs its sentence")

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"layer": self.layer, "check": self.check, "result": self.result}
        if self.justification:
            d["justification"] = self.justification
        d["detail"] = self.detail
        if self.evidence:
            d["evidence"] = [list(e) for e in self.evidence]
        return d


@dataclass
class Facts:
    """What the scan recorded about the image, as far as the checks need it. Checks never open the firmware."""
    kernel_configs: list[dict] = field(default_factory=list)
    # names of the kernel modules the image ships, as stems (mac80211, nf_nat)
    kernel_modules: set[str] = field(default_factory=set)
    # the names each kernel image exports: [{"location", "version", "names": [...]}]
    kernel_symbols: list[dict] = field(default_factory=list)
    # the module files the image ships: {"count", "versions", "stems", "names"} (their exported names)
    kernel_module_files: dict = field(default_factory=dict)
    # what the image is: {"os": {"linux", ...}, "arch": {"mips", ...}}; an empty set means not known
    platform: dict[str, set[str]] = field(default_factory=dict)
    # ELF files by path: {"exports": [...], "imports": [...], "needed": [...], "symbols_complete": bool, ...}
    elf: dict[str, dict] = field(default_factory=dict)
    # the files of each component, by bom-ref
    component_files: dict[str, list[str]] = field(default_factory=dict)
    # component -> the components it depends on (linked libraries, declared package dependencies)
    dependencies: dict = field(default_factory=dict)
    # services the image starts and what it configures: filled by the scan's detectors
    services: list[dict] = field(default_factory=list)
    configs: list[dict] = field(default_factory=list)
    # compiled-in feature lists by component and family: {bom-ref: {"busybox": {"awk", "ash", ...}}}
    features: dict[str, dict] = field(default_factory=dict)
    # patch presence decided per library file by the fix packs: {"packs": [...], "files": {path: [decisions]}}
    patch_presence: dict = field(default_factory=dict)
