"""Corpus D: RTOS and microcontroller sample builds with build-manifest truth.

Build: ``python -m bench build D [--limit N]`` (builds only items without a truth.json); ``retruth`` rewrites the
truth of built items after a truth-rule change (no Docker). Families so far:

- Zephyr 3.7.2 (LTS), ``zephyr-3.7-<board>-<sample>``: builder image from the Zephyr CI image v0.26.18 (SDK 0.16.9,
  the SDK named by v3.7.2's SDK_VERSION), digest-pinned in bench/docker/D/Dockerfile.zephyr.
- Zephyr 4.1.0, ``zephyr-4.1-<board>-<sample>``: CI image v0.27.6.1 (SDK 0.17.1-rc4), digest-pinned in
  bench/docker/D/Dockerfile.zephyr4; a subset of the 3.7 boards and samples.
- ESP-IDF 5.4.5, ``idf-5.4-<target>-<example>``: the espressif/idf image pinned by digest
  (bench/docker/D/Dockerfile.idf), builder bench/corpora/_d_idf.py.

The builders are bench/corpora/_d_zephyr.py (``west spdx --init``, ``west build``, ``west spdx`` per item, with the
output overlay of _d_zephyr.py) and bench/corpora/_d_idf.py. Truth is written by _d_truth.py: the modules compiled
into a Zephyr image (west spdx packages with compiled files) and the components of esp-idf-sbom
(CycloneDX). esp-idf-sbom lists the build graph, not the linked code, so each ESP-IDF module also carries
``linked`` (decided from the item's ELF, _d_truth.idf_module_linked); the scorer counts recall over linked modules.

Each item directory ``<data root>/corpora/D/items/<id>/`` holds the flashable artifacts (Zephyr: zephyr.bin / zephyr.hex
/ zephyr.elf; ESP-IDF: merged-binary.bin, the app .bin, bootloader.bin, partition-table.bin, the ELF) and
``truth.json``. The headline image is the .bin or merged image; the ELF is a second view. Nothing here comes from
firmbom.

Families not yet built (NuttX, FreeRTOS, RIOT, ThreadX) are listed in ``NOT_BUILT`` with the reason.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .. import common
from . import _d_truth as truth

CORPUS = "D"
BENCH = Path(__file__).resolve().parent.parent  # bench/
DOCKER = BENCH / "docker" / CORPUS
WORKSPACE_VOLUME = "firmbom-bench-d-work"  # west workspaces and idf scratch: a Docker volume (a cache)

# Zephyr release lines: builder image, Dockerfile and the item-id prefix. The CI image is the one whose SDK is the
# release's SDK_VERSION (3.7.2 -> 0.16.9; 4.1.0 -> 0.17.0, the v0.27.6.1 image carries 0.17.1-rc4).
ZEPHYR_LINES: dict[str, dict[str, str]] = {
    "3.7.2": {"tag": "firmbom-bench-d-zephyr:1", "dockerfile": "Dockerfile.zephyr",
              "base": "zephyrprojectrtos/ci:v0.26.18", "prefix": "zephyr-3.7"},
    "4.1.0": {"tag": "firmbom-bench-d-zephyr4:1", "dockerfile": "Dockerfile.zephyr4",
              "base": "zephyrprojectrtos/ci:v0.27.6.1", "prefix": "zephyr-4.1"},
}
IDF_VERSION = "5.4.5"
IDF_TAG = "firmbom-bench-d-idf:1"

# (board, sample path under the Zephyr tree, short name)
ZEPHYR_MATRIX: list[tuple[str, str, str]] = [
    ("qemu_x86", "samples/hello_world", "hello_world"),
    ("qemu_cortex_m3", "samples/hello_world", "hello_world"),
    ("nrf52840dk/nrf52840", "samples/hello_world", "hello_world"),
    ("qemu_riscv32", "samples/hello_world", "hello_world"),
    ("esp32", "samples/hello_world", "hello_world"),
    ("qemu_x86", "samples/net/sockets/echo_server", "echo_server"),
    ("qemu_cortex_m3", "samples/net/sockets/echo_server", "echo_server"),
    ("qemu_x86", "samples/subsys/shell/shell_module", "shell_module"),
    ("nrf52840dk/nrf52840", "samples/subsys/shell/shell_module", "shell_module"),
    ("qemu_riscv32", "samples/subsys/shell/shell_module", "shell_module"),
    ("nrf52840dk/nrf52840", "samples/bluetooth/peripheral", "peripheral"),
    ("nrf52840dk/nrf52840", "samples/subsys/fs/littlefs", "littlefs"),
    ("qemu_cortex_m3", "samples/subsys/fs/littlefs", "littlefs"),
]
# 4.1.0 subset: the same boards and samples that the 3.7 line builds
ZEPHYR4_MATRIX: list[tuple[str, str, str]] = [
    ("qemu_x86", "samples/hello_world", "hello_world"),
    ("qemu_cortex_m3", "samples/hello_world", "hello_world"),
    ("nrf52840dk/nrf52840", "samples/hello_world", "hello_world"),
    ("qemu_riscv32", "samples/hello_world", "hello_world"),
    ("esp32", "samples/hello_world", "hello_world"),
    ("qemu_x86", "samples/net/sockets/echo_server", "echo_server"),
    ("qemu_x86", "samples/subsys/shell/shell_module", "shell_module"),
    ("nrf52840dk/nrf52840", "samples/subsys/shell/shell_module", "shell_module"),
    ("nrf52840dk/nrf52840", "samples/bluetooth/peripheral", "peripheral"),
    ("nrf52840dk/nrf52840", "samples/subsys/fs/littlefs", "littlefs"),
]

# (target, example path under the IDF tree, short name)
IDF_MATRIX: list[tuple[str, str, str]] = [
    ("esp32", "examples/wifi/getting_started/station", "station"),
    ("esp32c3", "examples/wifi/getting_started/station", "station"),
    ("esp32", "examples/protocols/https_request", "https_request"),
    ("esp32c3", "examples/protocols/https_request", "https_request"),
    ("esp32", "examples/bluetooth/nimble/bleprph", "bleprph"),
    ("esp32c3", "examples/bluetooth/nimble/bleprph", "bleprph"),
    ("esp32", "examples/storage/spiffs", "spiffs"),
    ("esp32c3", "examples/storage/spiffs", "spiffs"),
]

NOT_BUILT = {
    "nuttx": "not started (NuttX sim/qemu config and .config truth are planned next)",
    "freertos": "not started (FreeRTOS-Kernel + FreeRTOS-Plus demos on QEMU Cortex-M planned next)",
    "riscv-threadx": "not started (ThreadX + NetX Duo CMake sample planned next)",
    "riscv-riot": "not started (RIOT release examples planned next)",
}


def zephyr_items(version: str) -> list[dict[str, Any]]:
    matrix = ZEPHYR4_MATRIX if version.startswith("4.") else ZEPHYR_MATRIX
    prefix = ZEPHYR_LINES[version]["prefix"]
    out: list[dict[str, Any]] = []
    for board, sample, short in matrix:
        bname = "nrf52840dk" if board == "nrf52840dk/nrf52840" else board.split("/")[0]
        iid = f"{prefix}-{bname}-{short}"
        out.append({"id": iid, "board": board, "sample": sample, "family": prefix, "version": version})
    return out


def idf_items() -> list[dict[str, Any]]:
    return [{"id": f"idf-5.4-{t}-{short}", "target": t, "example": ex, "family": "esp-idf", "version": IDF_VERSION}
            for t, ex, short in IDF_MATRIX]


def all_items() -> list[dict[str, Any]]:
    return [i for v in ZEPHYR_LINES for i in zephyr_items(v)] + idf_items()


def _docker(args: list[str], timeout: int = 8 * 3600) -> None:
    p = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"docker {args[0]} failed: {p.stderr[-2000:]}")
    print(p.stdout[-3000:])


def _image_id(tag: str) -> str:
    return subprocess.run(["docker", "image", "inspect", tag, "--format", "{{.Id}}"], capture_output=True,
                          text=True, encoding="utf-8", errors="replace").stdout.strip()


def _base_digest(base: str) -> str:
    return subprocess.run(["docker", "image", "inspect", base, "--format", "{{index .RepoDigests 0}}"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip()


def _builder_record(tag: str, base: str, dockerfile: Path, orchestrator: Path) -> dict[str, Any]:
    return {"image": tag, "image_id": _image_id(tag), "base": _base_digest(base),
            "dockerfile_sha256": common.sha256_file(dockerfile),
            "orchestrator_sha256": common.sha256_file(orchestrator),
            "truth_sha256": common.sha256_file(BENCH / "corpora" / "_d_truth.py")}


def _root() -> Path:
    return common.corpus_dir(CORPUS)


def _run_family(kind: str, items: list[dict[str, Any]], version: str) -> dict[str, Any]:
    """Run one builder container for a family (one container at a time). Returns the builder's report."""
    root = _root()
    plans = root / "plans"
    plans.mkdir(exist_ok=True)
    plan = plans / f"{kind}-{version}.json"
    plan.write_text(json.dumps({"items": items}, indent=1), encoding="utf-8")
    ctr_plan = f"/out/plans/{plan.name}"
    if kind == "zephyr":
        tag, script = ZEPHYR_LINES[version]["tag"], "/src/_d_zephyr.py"
    else:
        tag, script = IDF_TAG, "/src/_d_idf.py"
    args = ["run", "--rm", "--entrypoint", "python3",
            "-v", f"{root.as_posix()}:/out",
            "-v", f"{(BENCH / 'corpora').as_posix()}:/src:ro",
            "-v", f"{WORKSPACE_VOLUME}:/work",
            tag, script, "--version", version, "--plan", ctr_plan, "--out", "/out"]
    _docker(args)
    rep = root / f"build_report-{kind}-{version}.json"
    return json.loads(rep.read_text(encoding="utf-8"))


def _build_images(zephyr_versions: list[str]) -> None:
    for v in zephyr_versions:
        line = ZEPHYR_LINES[v]
        _docker(["build", "-t", line["tag"], "-f", str(DOCKER / line["dockerfile"]), str(DOCKER)])
    _docker(["build", "-t", IDF_TAG, "-f", str(DOCKER / "Dockerfile.idf"), str(DOCKER)])


def _write_item(item_dir: Path, plan_item: dict[str, Any], rec: dict[str, Any] | None = None) -> dict[str, Any]:
    """truth.json and the manifest record of one built item (files hashed from disk)."""
    kind = "zephyr" if plan_item["family"] != "esp-idf" else "esp-idf"
    doc = truth.build_truth(kind, item_dir.name, item_dir, {**plan_item, **(rec or {})})
    (item_dir / "truth.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    files = {f"items/{item_dir.name}/{p.name}": common.sha256_file(p)
             for p in sorted(item_dir.iterdir()) if p.is_file()}
    if (item_dir / "spdx").exists():
        files.update({f"items/{item_dir.name}/spdx/{p.name}": common.sha256_file(p)
                      for p in sorted((item_dir / "spdx").glob("*")) if p.is_file()})
    return {"family": plan_item["family"], "files": files, "headline": doc["headline"]}


def build(limit: int | None = None) -> None:
    """Build every planned item that has no truth.json yet (Zephyr lines, then ESP-IDF). ``limit`` caps the new
    items per family (smoke run)."""
    root = _root()
    versions = list(ZEPHYR_LINES)
    _build_images(versions)
    m = common.load_manifest(CORPUS)
    m["builders"] = {
        **{f"zephyr-{v}": _builder_record(ZEPHYR_LINES[v]["tag"], ZEPHYR_LINES[v]["base"],
                                          DOCKER / ZEPHYR_LINES[v]["dockerfile"], BENCH / "corpora" / "_d_zephyr.py")
           for v in versions},
        "esp-idf": _builder_record(IDF_TAG, "espressif/idf:v5.4.5", DOCKER / "Dockerfile.idf",
                                   BENCH / "corpora" / "_d_idf.py")}
    m["not_built"] = NOT_BUILT
    # items already built (truth.json present) are kept; only the others are built
    done = {p.name for p in (root / "items").glob("*") if (p / "truth.json").exists()} if (
        root / "items").exists() else set()
    plan_by_id = {i["id"]: i for i in all_items()}
    todo: dict[str, list[dict[str, Any]]] = {}
    for v in versions:
        todo[f"zephyr-{v}"] = [i for i in zephyr_items(v) if i["id"] not in done]
    todo["esp-idf"] = [i for i in idf_items() if i["id"] not in done]
    if limit:
        todo = {k: v[:limit] for k, v in todo.items()}
    reports: dict[str, Any] = {}
    for key, items_ in todo.items():
        if not items_:
            reports[key] = {"items": []}
        elif key == "esp-idf":
            reports[key] = _run_family("idf", items_, IDF_VERSION)
        else:
            reports[key] = _run_family("zephyr", items_, key.split("-", 1)[1])
    m["build_reports"] = {k: [{"item": r["item"], "status": r["status"], "error": r.get("error", "")}
                              for r in v["items"]] for k, v in reports.items()}
    ids = []
    for key, rep in reports.items():
        for rec in rep["items"]:
            if rec["status"] != "ok" or (key == "esp-idf" and not rec.get("merge_ok", True)):
                continue
            entry = _write_item(root / "items" / rec["item"], plan_by_id[rec["item"]], rec)
            m["items"][rec["item"]] = entry
            ids.append(rec["item"])
    m["items"] = dict(sorted(m["items"].items()))
    common.save_manifest(CORPUS, m)
    assigned = common.assign(CORPUS, ids)
    counts = {s: sum(1 for v in assigned.values() if v == s) for s in ("tuning", "heldout")}
    print(f"D: {len(ids)} items built, split {counts}")


def retruth() -> None:
    """Rewrite truth.json and the manifest entries of every built item from the files on disk (no Docker).

    Use after a change to the truth rules (_d_truth.py); the artifacts themselves are not rebuilt.
    """
    root = _root()
    m = common.load_manifest(CORPUS)
    plan_by_id = {i["id"]: i for i in all_items()}
    n = 0
    for item_dir in sorted((root / "items").glob("*")):
        if not (item_dir / "truth.json").exists() or item_dir.name not in plan_by_id:
            continue
        m["items"][item_dir.name] = _write_item(item_dir, plan_by_id[item_dir.name])
        n += 1
    m["items"] = dict(sorted(m["items"].items()))
    common.save_manifest(CORPUS, m)
    print(f"D: truth rewritten for {n} items")


def items() -> list[tuple[str, Path, Path]]:
    """[(item_id, headline image path, truth path)] for every built item (the .bin or merged image)."""
    m = common.load_manifest(CORPUS)
    out = []
    for item, rec in sorted(m["items"].items()):
        d = _root() / "items" / item
        img = d / rec["headline"]
        truth_p = d / "truth.json"
        if img.exists() and truth_p.exists():
            out.append((item, img, truth_p))
    return out
