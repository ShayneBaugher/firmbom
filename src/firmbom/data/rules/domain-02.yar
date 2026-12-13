// firmbom YARA rules, lane 02: Automotive: SOME/IP and Adaptive middleware
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l02_dbus_cpp {
  meta:
    name = "dbus-c++"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n1 = "dbus-c++: " ascii
    $s1 = "no default dispatcher set for new connection" ascii
    $s2 = "DBus::Connection::remove_match: %s (%s)." ascii
    $s3 = "dispatch_pending_private: do_dispatch error" ascii
    $s4 = "void DBus::Object::set_timeout(int)" ascii
    $s5 = "16ReturnLaterError" ascii
  condition:
    $n1 and 2 of ($s*)
}

rule fb_l02_dbus_cpp_ubports {
  meta:
    name = "dbus-cpp"
    license = "LGPL-3.0-only"
    origin = "open-source"
  strings:
    $n1 = "/usr/share/dbus-cpp/session.conf" ascii
    $n2 = "/usr/share/dbus-cpp/system.conf" ascii
    $s1 = "core::dbus::PendingCall cannot be constructed for null object." ascii
    $s2 = "Error setting up pending call notification." ascii
    $s3 = "Message does not contain error information" ascii
  condition:
    1 of ($n*) and 2 of ($s*)
}
rule fb_l02_sdbus_cpp {
  meta:
    name = "sdbus-c++"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    version = "sdbus-cpp-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/src/"
  strings:
    $v  = /sdbus-cpp-[0-9]+\.[0-9]+\.[0-9]+\/src\// ascii
    $n1 = "org.sdbuscpp.Error" ascii
    $s1 = "Failed to emit InterfacesRemoved signal for all registered interfaces" ascii
    $s2 = "Failed to emit InterfacesAdded signal for all registered interfaces" ascii
    $s3 = "Failed to open pseudo bus" ascii
    $s4 = "Failed to flush bus on opening" ascii
    $s5 = "Failed to register object vtable" ascii
  condition:
    3 of ($s*) or $v or $n1
}

