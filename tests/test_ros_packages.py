"""ROS 1 / ROS 2 package manifests in install trees (share/<pkg>/package.xml, ament index markers)."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.ros_packages import _prefix_distro, parse_package_xml
from firmbom.scan import scan

from test_build_paths import _tar

# Real manifests (github.com/ros/ros: clients/roscpp at hydro-devel, trimmed-free; ros2/rclcpp at rolling and
# ros/catkin at noetic-devel, trimmed to the fields read). See examples/SOURCES.txt.
FORMAT1 = b"""<package>
  <name>roscpp</name>
  <version>1.10.12</version>
  <description>
    roscpp is a C++ implementation of ROS. It provides
    a <a href="http://www.ros.org/wiki/Client%20Libraries">client
    library</a> that enables C++ programmers to quickly interface with ROS.
  </description>
  <maintainer email="dthomas@osrfoundation.org">Dirk Thomas</maintainer>
  <license>BSD</license>

  <url>http://ros.org/wiki/roscpp</url>
  <author>Morgan Quigley</author>
  <author>Josh Faust</author>

  <buildtool_depend>catkin</buildtool_depend>

  <build_depend version_gte="0.3.17">cpp_common</build_depend>
  <build_depend>rosconsole</build_depend>

  <run_depend version_gte="0.3.17">cpp_common</run_depend>
  <run_depend>message_runtime</run_depend>
  <run_depend>rosconsole</run_depend>
</package>
"""

FORMAT2 = b"""<?xml version="1.0"?>
<?xml-model href="http://download.ros.org/schema/package_format2.xsd" schematypens="http://www.w3.org/2001/XMLSchema"?>
<package format="2">
  <name>rclcpp</name>
  <version>33.2.2</version>
  <description>The ROS client library in C++.</description>

  <maintainer email="ivanpauno@ekumenlabs.com">Ivan Paunovic</maintainer>
  <maintainer email="william@openrobotics.org">William Woodall</maintainer>

  <license>Apache-2.0</license>

  <author email="dthomas@openrobotics.org">Dirk Thomas</author>

  <buildtool_depend>ament_cmake_ros</buildtool_depend>
  <build_depend>ament_index_cpp</build_depend>
  <build_export_depend>rcl_interfaces</build_export_depend>

  <depend>rcl</depend>
  <depend>rcutils</depend>
  <depend>rmw</depend>

  <test_depend>ament_lint_auto</test_depend>

  <export>
    <build_type>ament_cmake</build_type>
  </export>
</package>
"""

FORMAT3 = b"""<?xml version="1.0"?>
<?xml-model
  href="http://download.ros.org/schema/package_format3.xsd"
  schematypens="http://www.w3.org/2001/XMLSchema"?>
<package format="3">
  <name>catkin</name>
  <version>0.8.12</version>
  <description>Low-level build system macros and infrastructure for ROS.</description>
  <maintainer email="geoff@openrobotics.org">Geoffrey Biggs</maintainer>
  <maintainer email="ivanpauno@ekumenlabs.com">Ivan Santiago Paunovic</maintainer>
  <license>BSD</license>
  <url type="website">http://wiki.ros.org/catkin</url>
  <url type="bugtracker">https://github.com/ros/catkin/issues</url>
  <url type="repository">https://github.com/ros/catkin</url>

  <author>Troy Straszheim</author>
  <author email="tfoote@openrobotics.org">Tully Foote</author>

  <depend condition="$ROS_PYTHON_VERSION == 3" version_gt="0.4.3">python3-catkin-pkg</depend>
  <buildtool_depend>cmake</buildtool_depend>
  <build_export_depend>google-mock</build_export_depend>
  <test_depend>python3-nose</test_depend>

  <export>
    <rosdoc config="rosdoc.yaml"/>
    <architecture_independent/>
  </export>
</package>
"""

RCLCPP_ROOT = "/opt/ros/humble/share/rclcpp"


def test_parse_format1_roscpp():
    rec = parse_package_xml(FORMAT1, "roscpp")
    assert rec is not None and rec["format"] == "1" and rec["version"] == "1.10.12"
    assert rec["licenses"] == ["BSD"] and rec["maintainers"] == ["Dirk Thomas"]
    assert rec["authors"] == ["Morgan Quigley", "Josh Faust"] and rec["homepage"] == "http://ros.org/wiki/roscpp"
    # build_depend and buildtool_depend are not runtime needs; run_depend is (format 1 tag)
    assert rec["depends"] == ["cpp_common", "message_runtime", "rosconsole"]


def test_parse_format2_rclcpp_and_format3_catkin():
    r2 = parse_package_xml(FORMAT2, "rclcpp")
    assert r2 is not None and r2["format"] == "2" and r2["version"] == "33.2.2"
    assert r2["licenses"] == ["Apache-2.0"] and r2["homepage"] is None
    assert r2["depends"] == ["rcl", "rcutils", "rmw"]
    r3 = parse_package_xml(FORMAT3, "catkin")
    assert r3 is not None and r3["format"] == "3" and r3["version"] == "0.8.12"
    assert r3["homepage"] == "http://wiki.ros.org/catkin"  # the website url, not the first (bugtracker) one
    assert r3["depends"] == ["python3-catkin-pkg"] and r3["maintainers"][0] == "Geoffrey Biggs"


def test_parse_refuses_non_manifests():
    assert parse_package_xml(FORMAT2, "other") is None  # the directory must be the package's name
    assert parse_package_xml(FORMAT2.replace(b'format="2"', b'format="9"'), "rclcpp") is None
    assert parse_package_xml(FORMAT2.replace(b"<package", b"<project", 1).replace(b"</package>", b"</project>"),
                             "rclcpp") is None
    dtd = b'<?xml version="1.0"?><!DOCTYPE package [<!ENTITY x "y">]><package><name>rclcpp</name></package>'
    assert parse_package_xml(dtd, "rclcpp") is None  # DTD and entities are refused
    assert parse_package_xml(FORMAT2.replace(b"33.2.2", b"v33"), "rclcpp") is None  # version must start with a digit


def test_prefixes():
    assert _prefix_distro("/opt/ros/humble") == (True, "humble")
    assert _prefix_distro("/home/u/ws/install/rclcpp") == (True, None)
    assert _prefix_distro("/usr") == (True, None) and _prefix_distro("") == (True, None)
    assert _prefix_distro("/var/lib/foo") == (False, None)
    assert _prefix_distro("/opt/other") == (False, None)


def test_ros2_install_tree_end_to_end(tmp_path: Path):
    img = tmp_path / "ros.tar"
    _tar(img, {
        "/etc/os-release": b"ID=ubuntu\n",
        f"{RCLCPP_ROOT}/package.xml": FORMAT2,
        "/opt/ros/humble/share/ament_index/resource_index/packages/rclcpp": b"",
    })
    comps = [c for c in scan(img, tmp_path / "w", isolate=False).components if c.name == "rclcpp"]
    c = next(c for c in comps if c.version)
    assert c.version == "33.2.2" and c.purl == "pkg:generic/rclcpp@33.2.2"
    assert c.licenses == ["Apache-2.0"] and c.supplier == "Ivan Paunovic"
    assert c.properties["firmbom:ros_distro"] == "humble" and c.properties["firmbom:ros_package_format"] == "2"
    assert any(f.endswith(f"{RCLCPP_ROOT}/package.xml") for f in c.files)
    assert any(f.endswith("ament_index/resource_index/packages/rclcpp") for f in c.files)
    assert len([x for x in comps if x.version]) == 1  # one sighting, not one per file


def test_ros1_catkin_install_and_marker_only(tmp_path: Path):
    img = tmp_path / "ros1.tar"
    _tar(img, {
        "/opt/ros/noetic/share/catkin/package.xml": FORMAT3,
        "/opt/ros/noetic/share/roscpp_extra/package.xml": b"<package><name>roscpp_extra</name>"
                                                          b"<version>1.0.0</version></package>",
        "/opt/ros/noetic/share/ament_index/resource_index/packages/only_marker": b"",
    })
    got = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components if c.name in
           ("catkin", "roscpp_extra", "only_marker")}
    assert got["catkin"].version == "0.8.12" and got["catkin"].properties["firmbom:ros_distro"] == "noetic"
    assert got["catkin"].purl == "pkg:generic/catkin@0.8.12"
    # a format 1 manifest has no format attribute and is still read
    assert got["roscpp_extra"].version == "1.0.0"
    assert got["only_marker"].version is None and got["only_marker"].purl == "pkg:generic/only_marker"


def test_malformed_inputs_yield_nothing(tmp_path: Path):
    bad = {
        "empty": b"",
        "truncated": FORMAT2[: len(FORMAT2) // 2],
        "garbage": bytes(range(256)) * 4,
        "latin1": b'<?xml version="1.0" encoding="utf-8"?><package format="2"><name>latin1</name>'
                  b'<version>1.0.0</version><description>caf\xe9</description></package>',
        "huge": b"<package><name>" + b"a" * 300 + b"</name><version>1.0.0</version></package>",
    }
    img = tmp_path / "bad.tar"
    _tar(img, {f"/opt/ros/humble/share/{k}/package.xml": v for k, v in bad.items()})
    names = {c.name for c in scan(img, tmp_path / "w", isolate=False).components}
    assert not names & set(bad)
    assert parse_package_xml(b"", "x") is None and parse_package_xml(bytes(range(256)), "x") is None
    assert parse_package_xml(b"<package format='2'><name>x</name><version>1</version>", "x") is None

def test_dpkg_owned_manifest_is_left_to_the_package_database(tmp_path: Path):
    status = (b"Package: ros-humble-rclcpp\nStatus: install ok installed\nVersion: 33.2.2-1\n"
              b"Architecture: amd64\nMaintainer: Open Robotics\nDescription: ROS client library\n\n")
    img = tmp_path / "dpkg-ros.tar"
    _tar(img, {
        "/etc/os-release": b"ID=ubuntu\n",
        "/var/lib/dpkg/status": status,
        "/var/lib/dpkg/info/ros-humble-rclcpp:amd64.list":
            f"{RCLCPP_ROOT}/package.xml\n/opt/ros/humble/share/ament_index/resource_index/packages/rclcpp\n".encode(),
        f"{RCLCPP_ROOT}/package.xml": FORMAT2,
        "/opt/ros/humble/share/ament_index/resource_index/packages/rclcpp": b"",
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    assert not any(c.name == "rclcpp" and c.purl and c.purl.startswith("pkg:generic/") for c in comps)
    deb = next(c for c in comps if c.name == "ros-humble-rclcpp")
    assert deb.purl.startswith("pkg:deb/") and any(f.endswith(f"{RCLCPP_ROOT}/package.xml") for f in deb.files)

