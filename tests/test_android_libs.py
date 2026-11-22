"""AndroidX / kotlinx / Play services libraries bundled in APKs."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar


def test_apk_bundled_library_versions(tmp_path: Path):
    apk = "/system/app/Demo/Demo.apk"
    img = tmp_path / "sys.tar"
    _tar(img, {
        f"{apk}/META-INF/androidx.core_core.version": b"1.12.0\n",
        f"{apk}/META-INF/com.google.android.material_material.version": b"1.11.0",
        f"{apk}/META-INF/kotlinx_coroutines_core.version": b"1.7.3",
        f"{apk}/META-INF/MANIFEST.version": b"not a lib",
        f"{apk}/META-INF/androidx.compose.ui_ui.version": b"task ':compose:ui:ui:writeVersionFile'",
        f"{apk}/play-services-basement.properties": b"version=18.3.0\nclient=play-services-basement\n",
        f"{apk}/firebase-common.properties": b"version=20.4.2\nclient=firebase-common\n",
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    got = {(c.purl.split("@")[0], c.version) for c in comps if c.purl and c.purl.startswith("pkg:maven/")}
    assert got == {
        ("pkg:maven/androidx.core/core", "1.12.0"),
        ("pkg:maven/com.google.android.material/material", "1.11.0"),
        ("pkg:maven/org.jetbrains.kotlinx/kotlinx-coroutines-core", "1.7.3"),
        ("pkg:maven/com.google.android.gms/play-services-basement", "18.3.0"),
        ("pkg:maven/com.google.firebase/firebase-common", "20.4.2"),
    }
    by = {c.purl.split("@")[0]: c for c in comps if c.purl and c.purl.startswith("pkg:maven/")}
    for p in ("pkg:maven/androidx.core/core", "pkg:maven/org.jetbrains.kotlinx/kotlinx-coroutines-core",
              "pkg:maven/com.google.android.material/material"):
        assert by[p].origin == "open-source" and "Apache-2.0" in str(by[p].licenses), p
    assert by["pkg:maven/com.google.android.gms/play-services-basement"].origin != "open-source"
