// firmbom YARA rules, lane 09: IVI, HMI and graphics
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l09_imgui {
  meta:
    name = "imgui"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Calling End() too many times!" ascii
    $s2 = "Must call EndChild() and not End()!" ascii
    $s3 = "Forgot to call ImGui::NewFrame()?" ascii
    $s4 = "Invalid flags for IsItemHovered()!" ascii
    $s5 = "Warning: owning Window is inactive. This DrawList is not being rendered!" ascii
    $s6 = "FocusItem() ignored while DragDropActive!" ascii
    $s7 = "Dear ImGui Metrics/Debugger" ascii
  condition:
    3 of ($s*)
}


rule fb_l09_libdrm {
  meta:
    extends = "libdrm"
  strings:
    $s1 = "libdrm.so.2" ascii
    $s2 = "DRM_IOCTL_VERSION: %s" ascii
    $s3 = "drmGetLibVersion" ascii
    $s4 = "drmAgpMemoryAvail" ascii
    $s5 = "drmScatterGatherAlloc" ascii
  condition:
    $s2 and 2 of ($s1, $s3, $s4, $s5)
}


rule fb_l09_pango {
  meta:
    extends = "pango"
    version = "(?P<version>1\\.[0-9]{2}\\.[0-9]{1,2})\\x00+Pango version too"
  strings:
    $v  = /1\.[0-9]{2}\.[0-9]{1,2}\x00+Pango version too (old|new) \(major mismatch\)/
    $s1 = "Pango version too old (micro mismatch)" ascii
    $s2 = "Pango version too new (micro mismatch)" ascii
    $s3 = "libpango-1.0.so.0" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l09_qtwebengine {
  meta:
    name = "qtwebengine"
    license = "LGPL-3.0-only"
    origin = "open-source"
    version = "QtWebEngine/(?P<version>5\\.15\\.[0-9]{1,2}) Chrome/"
  strings:
    $v  = /QtWebEngine\/5\.15\.[0-9]{1,2} Chrome\/[0-9.]{5,20}/
    $s1 = "QTWEBENGINE_CHROMIUM_FLAGS" ascii
    $s2 = "QTWEBENGINEPROCESS_PATH" ascii
    $s3 = "Qt WebEngine resources not found at %s. Trying parent directory..." ascii
    $s4 = "WebEngineContext used before QtWebEngine::initialize() or OpenGL context creation failed." ascii
    $s5 = "qtwebengine_dictionaries" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l09_skia {
  meta:
    name = "skia"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "Skia/PDF m(?P<version>[0-9]{2,3})"
  strings:
    $v  = /Skia\/PDF m[0-9]{2,3}/
    $s1 = "SkSL color filters must target #version 100" ascii
    $s2 = "../../src/sksl/SkSLModuleLoader.cpp" ascii
    $s3 = "../../src/core/SkPath.cpp" ascii
    $s4 = "sksl_synthetic_uniforms" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l09_slint {
  meta:
    name = "slint"
    license = "GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0"
    origin = "open-source"
    version = "slint\\.dev/releases/(?P<version>1\\.[0-9]{1,2}\\.[0-9]{1,2})/docs"
  strings:
    $v  = /slint\.dev\/releases\/1\.[0-9]{1,2}\.[0-9]{1,2}\/docs/
    $s1 = "Please select an output with the SLINT_DRM_OUTPUT environment variable and re-run the program." ascii
    $s2 = "Timers only work in the thread that runs the Slint event loop." ascii
    $s3 = "Invalid refresh rate in SLINT_DRM_MODE value '" ascii
    $s4 = "Slint layout error: " ascii
    $s5 = "Python wrapper for Slint's `styled-text` type." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l09_wayland {
  meta:
    extends = "wayland"
  strings:
    $s1 = "error: received delete_id for unknown id (%u)" ascii
    $s2 = "Error marshalling request for %s.%s: %s" ascii
    $s3 = "Error sending request for %s.%s: %s" ascii
    $s4 = "warning: queue \"%s\" %p destroyed while proxies still attached:" ascii
    $s5 = "interface '%s' has no event %u" ascii
    $s6 = "libwayland-client.so.0" ascii
  condition:
    $s6 and 2 of ($s1, $s2, $s3, $s4, $s5)
}

