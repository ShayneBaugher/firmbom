"""AUTOSAR Adaptive manifests, SOME/IP instances and MDF 4 channel lists (extensions of auto2_calib)."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto3"


def run(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def rows(tmp_path: Path, fixture: str):
    t = run(tmp_path, (FIX / fixture).read_bytes(), fixture)
    assert t.nodes[0].fmt == "arxml", t.nodes[0].meta
    comp = next(n for n in t.nodes if n.path.endswith("components.txt"))
    return t.nodes[0].meta["format_info"], t.blob_path(comp).read_text().splitlines()


def test_execution_manifest_lists_endpoints_and_function_groups(tmp_path):
    info, lines = rows(tmp_path, "execution_manifest.arxml")
    assert info["arxml_items"]["FUNCTION-GROUP"] == 1
    assert "AP-APPLICATION-ENDPOINT\t/ExecutionManifest/ServerUnicastTcp\tport_number=8080" in lines
    assert "NETWORK-ENDPOINT\t/ExecutionManifest/RpcServerEP\tipv_4_address=127.0.0.1" in lines


def test_someip_instances_without_short_name_are_listed_with_their_ids(tmp_path):
    _, lines = rows(tmp_path / "a", "extended_vehicle_manifest.arxml")
    got = next(ln for ln in lines if ln.startswith("PROVIDED-SOMEIP-SERVICE-INSTANCE"))
    assert "service_interface_id=5" in got and "major_version=1" in got and "service_instance_id=0" in got
    _, lines = rows(tmp_path / "b", "diagnostic_manager_manifest.arxml")
    assert any(ln.startswith("REQUIRED-SOMEIP-SERVICE-INSTANCE") and "service_interface_id=5" in ln for ln in lines)
    assert any(ln.endswith("dtc_number=49560") for ln in lines)


def test_health_monitoring_checkpoints(tmp_path):
    info, lines = rows(tmp_path, "health_monitoring_manifest.arxml")
    assert info["arxml_items"] == {"SUPERVISION-CHECKPOINT": 3}
    assert lines[2].endswith("DeadlineSupervisionTarget\tcheckpoint_id=2")


def test_mdf4_channels_match_asammdf(tmp_path):
    """chan.mf4 was written by asammdf 8.8.35; its own reader lists the same groups, channels, units and sizes."""
    t = run(tmp_path, (FIX / "chan.mf4").read_bytes(), "chan.mf4")
    info = t.nodes[0].meta["format_info"]
    assert info["mdf_groups"] == 2 and info["mdf_channels"] == 5
    ch = next(n for n in t.nodes if n.path.endswith("channels.txt"))
    assert t.blob_path(ch).read_text().splitlines() == [
        "group\t\t10 records", "channel\ttime\ts\ttype=2 datatype=4 bits=64",
        "channel\tEngineSpeed\trpm\ttype=0 datatype=4 bits=32", "channel\tCoolantTemp\tdegC\ttype=0 datatype=0 bits=8",
        "group\t\t5 records", "channel\ttime\ts\ttype=2 datatype=4 bits=64", "channel\tDoorState\t\ttype=0 datatype=2 bits=16"]


def test_mdf4_damaged_block_chain_is_a_warning_not_a_crash(tmp_path):
    raw = (FIX / "chan.mf4").read_bytes()
    t = run(tmp_path / "a", raw[:1200], "cut.mf4")  # cut inside the block tree
    assert t.nodes[0].fmt == "mdf4"
    bad = bytearray(raw)
    pos = raw.find(b"##CN")
    bad[pos + 24:pos + 32] = pos.to_bytes(8, "little")  # next channel = itself: a loop
    t = run(tmp_path / "b", bytes(bad), "loop.mf4")
    assert t.nodes[0].meta["format_info"]["mdf_channels"] <= 5


def test_mdf3_channels_match_asammdf(tmp_path):
    """chan3.mdf was written by asammdf 8.8.35 as MDF 3.30; its reader gives the same names, offsets, sizes, types."""
    t = run(tmp_path, (FIX / "chan3.mdf").read_bytes(), "chan3.mdf")
    info = t.nodes[0].meta["format_info"]
    assert t.nodes[0].fmt == "mdf3" and info["mdf_version"] == "3.30" and info["mdf_groups"] == 2
    ch = next(n for n in t.nodes if n.path.endswith("channels.txt"))
    lines = t.blob_path(ch).read_text().splitlines()
    assert lines[1] == "channel\ttime\ts\tbitoffset=0 bits=64 datatype=3"
    assert lines[3] == ("channel\tCoolantTemp_with_a_long_channel_name_beyond_32_chars\tdegC\t"
                        "bitoffset=96 bits=8 datatype=13")
    assert lines[-1] == "channel\tDoorState\t\tbitoffset=64 bits=16 datatype=14"


def test_mdf3_damage_and_lookalike(tmp_path):
    raw = (FIX / "chan3.mdf").read_bytes()
    t = run(tmp_path / "a", raw[:900], "cut.mdf")
    assert t.nodes[0].fmt == "mdf3"
    bad = bytearray(raw)
    pos = raw.find(b"CN")
    bad[pos + 4:pos + 8] = pos.to_bytes(4, "little")  # next channel points at itself
    t = run(tmp_path / "b", bytes(bad), "loop.mdf")
    assert t.nodes[0].meta["format_info"]["mdf_channels"] <= 5
    t = run(tmp_path / "c", b"MDF     3.30    " + bytes(range(256)) * 4, "junk.mdf")
    assert t.nodes[0].fmt != "mdf3"
