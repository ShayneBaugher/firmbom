"""Corpus C recipes: libraries, versions, build kinds and the neutral test programs.

Imported on the host (by bench/corpora/C.py) and inside the builder container (by _c_build.py, which reads this
file from the read-only /src mount). Nothing here depends on firmbom.

Each library gives: ``versions`` (version -> official release URL), ``kind`` (autotools | make | cmake), the
build arguments, ``libs`` (static library file names to link) and ``headers`` (header paths, relative to the
include root, used to find the include directory). ``program`` is the C source of the neutral test program
``prog``; it calls a handful of public functions so that the linker keeps a realistic part of the library.
"""

from __future__ import annotations

ARCHES = {
    # name: (configure host triplet or None for native, cc, ar, ranlib, strip, cmake processor)
    "x86_64": {"host": None, "cc": "gcc", "ar": "ar", "ranlib": "ranlib", "strip": "strip", "proc": "x86_64"},
    "aarch64": {"host": "aarch64-linux-gnu", "cc": "aarch64-linux-gnu-gcc", "ar": "aarch64-linux-gnu-ar",
                "ranlib": "aarch64-linux-gnu-ranlib", "strip": "aarch64-linux-gnu-strip", "proc": "aarch64"},
    "armv7": {"host": "arm-linux-gnueabihf", "cc": "arm-linux-gnueabihf-gcc", "ar": "arm-linux-gnueabihf-ar",
              "ranlib": "arm-linux-gnueabihf-ranlib", "strip": "arm-linux-gnueabihf-strip", "proc": "armv7l"},
    "mipsel": {"host": "mipsel-linux-gnu", "cc": "mipsel-linux-gnu-gcc", "ar": "mipsel-linux-gnu-ar",
               "ranlib": "mipsel-linux-gnu-ranlib", "strip": "mipsel-linux-gnu-strip", "proc": "mips"},
}

OPTS = {"O0": "-O0", "O2": "-O2", "Os": "-Os"}

BZIP2_PROG = r'''
#include <stdio.h>
#include <string.h>
#include "bzlib.h"
static char in[8192], out[16384], back[8192];
int main(int argc, char **argv) {
    unsigned int dl = sizeof out, bl = sizeof back;
    size_t i;
    for (i = 0; i < sizeof in; i++) in[i] = (char)('a' + (i * 7) % 26);
    int r1 = BZ2_bzBuffToBuffCompress(out, &dl, in, sizeof in, 9, 0, 30);
    int r2 = BZ2_bzBuffToBuffDecompress(back, &bl, out, dl, 0, 0);
    printf("%s %d %d %u %u\n", BZ2_bzlibVersion(), r1, r2, dl, bl);
    return argc > 5;
}
'''

XZ_PROG = r'''
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "lzma.h"
static uint8_t in[8192], out[16384], back[8192];
int main(int argc, char **argv) {
    size_t i, op = 0, ip = 0, bp = 0;
    uint64_t memlimit = 1 << 24;
    for (i = 0; i < sizeof in; i++) in[i] = (uint8_t)((i * 13) % 251);
    lzma_ret r1 = lzma_easy_buffer_encode(6, LZMA_CHECK_CRC64, NULL, in, sizeof in, out, &op, sizeof out);
    lzma_ret r2 = lzma_stream_buffer_decode(&memlimit, 0, NULL, out, &ip, op, back, &bp, sizeof back);
    printf("%s %d %d %zu\n", lzma_version_string(), (int)r1, (int)r2, bp);
    return argc > 5;
}
'''

LZ4_PROG = r'''
#include <stdio.h>
#include <string.h>
#include "lz4.h"
#include "lz4hc.h"
static char in[8192], out[16384], back[8192];
int main(int argc, char **argv) {
    size_t i;
    for (i = 0; i < sizeof in; i++) in[i] = (char)('A' + (i % 9));
    int n = LZ4_compress_default(in, out, sizeof in, sizeof out);
    int d = LZ4_decompress_safe(out, back, n, sizeof back);
    int h = LZ4_compress_HC(in, out, sizeof in, sizeof out, 9);
    printf("%s %d %d %d\n", LZ4_versionString(), n, d, h);
    return argc > 5;
}
'''

EXPAT_PROG = r'''
#include <stdio.h>
#include <string.h>
#include "expat.h"
static int elements = 0;
static void XMLCALL on_start(void *u, const XML_Char *name, const XML_Char **atts) {
    (void)u; (void)name; (void)atts; elements++;
}
static void XMLCALL on_end(void *u, const XML_Char *name) { (void)u; (void)name; }
int main(int argc, char **argv) {
    const char *doc = "<root a=\"1\"><item>one</item><item>two</item></root>";
    XML_Parser p = XML_ParserCreate(NULL);
    XML_SetElementHandler(p, on_start, on_end);
    enum XML_Status st = XML_Parse(p, doc, (int)strlen(doc), 1);
    printf("%s %d %d %d\n", XML_ExpatVersion(), (int)st, elements, (int)XML_GetErrorCode(p));
    XML_ParserFree(p);
    return argc > 5;
}
'''

CJSON_PROG = r'''
#include <stdio.h>
#include "cJSON.h"
int main(int argc, char **argv) {
    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "name", "device");
    cJSON_AddNumberToObject(root, "count", 42);
    char *s = cJSON_PrintUnformatted(root);
    cJSON *p = cJSON_Parse(s);
    cJSON *c = cJSON_GetObjectItemCaseSensitive(p, "count");
    printf("%s %s %g\n", cJSON_Version(), s, c ? c->valuedouble : 0.0);
    cJSON_free(s);
    cJSON_Delete(p);
    cJSON_Delete(root);
    return argc > 5;
}
'''

SQLITE_PROG = r'''
#include <stdio.h>
#include "sqlite3.h"
static int cb(void *u, int n, char **v, char **c) { (void)u; (void)n; (void)v; (void)c; return 0; }
int main(int argc, char **argv) {
    sqlite3 *db = NULL;
    char *err = NULL;
    int rc = sqlite3_open(":memory:", &db);
    rc |= sqlite3_exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);", cb, 0, &err);
    rc |= sqlite3_exec(db, "INSERT INTO t(v) VALUES('alpha'),('beta');", cb, 0, &err);
    rc |= sqlite3_exec(db, "SELECT v FROM t;", cb, 0, &err);
    printf("%s %d\n", sqlite3_libversion(), rc);
    sqlite3_close(db);
    return argc > 5;
}
'''

MBEDTLS_PROG = r'''
#include <stdio.h>
#include <string.h>
#include "mbedtls/sha256.h"
#include "mbedtls/version.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
int main(int argc, char **argv) {
    unsigned char digest[32];
    char ver[32];
    const char *msg = "firmware image";
    mbedtls_sha256((const unsigned char *)msg, strlen(msg), digest, 0);
    mbedtls_ssl_context ssl;
    mbedtls_x509_crt crt;
    mbedtls_ssl_init(&ssl);
    mbedtls_x509_crt_init(&crt);
    mbedtls_version_get_string_full(ver);
    printf("%s %02x%02x\n", ver, digest[0], digest[1]);
    mbedtls_ssl_free(&ssl);
    mbedtls_x509_crt_free(&crt);
    return argc > 5;
}
'''

JPEG_PROG = r'''
#include <stdio.h>
#include <stdlib.h>
#include "jpeglib.h"
int main(int argc, char **argv) {
    struct jpeg_compress_struct cinfo;
    struct jpeg_error_mgr jerr;
    unsigned char *buf = NULL;
    unsigned long len = 0;
    unsigned char row[64 * 3];
    int i, y;
    for (i = 0; i < 64 * 3; i++) row[i] = (unsigned char)(i * 3);
    cinfo.err = jpeg_std_error(&jerr);
    jpeg_create_compress(&cinfo);
    jpeg_mem_dest(&cinfo, &buf, &len);
    cinfo.image_width = 64;
    cinfo.image_height = 64;
    cinfo.input_components = 3;
    cinfo.in_color_space = JCS_RGB;
    jpeg_set_defaults(&cinfo);
    jpeg_set_quality(&cinfo, 75, TRUE);
    jpeg_start_compress(&cinfo, TRUE);
    for (y = 0; y < 64; y++) {
        JSAMPROW rp = row;
        jpeg_write_scanlines(&cinfo, &rp, 1);
    }
    jpeg_finish_compress(&cinfo);
    jpeg_destroy_compress(&cinfo);
    printf("%d %lu\n", JPEG_LIB_VERSION, len);
    free(buf);
    return argc > 5;
}
'''

PCRE2_PROG = r'''
#define PCRE2_CODE_UNIT_WIDTH 8
#include <stdio.h>
#include "pcre2.h"
int main(int argc, char **argv) {
    int errnum;
    PCRE2_SIZE erroff;
    char ver[64];
    pcre2_code *re = pcre2_compile((PCRE2_SPTR)"(\\w+)@(\\w+)\\.com", PCRE2_ZERO_TERMINATED, 0,
                                   &errnum, &erroff, NULL);
    pcre2_match_data *md = pcre2_match_data_create_from_pattern(re, NULL);
    int rc = pcre2_match(re, (PCRE2_SPTR)"mail bob@example.com now", PCRE2_ZERO_TERMINATED, 0, 0, md, NULL);
    pcre2_config(PCRE2_CONFIG_VERSION, ver);
    printf("%s %d\n", ver, rc);
    pcre2_match_data_free(md);
    pcre2_code_free(re);
    return argc > 5;
}
'''

JANSSON_PROG = r'''
#include <stdio.h>
#include <stdlib.h>
#include "jansson.h"
int main(int argc, char **argv) {
    json_error_t err;
    json_t *root = json_loads("{\"a\": [1, 2, \"x\"], \"b\": true}", 0, &err);
    json_t *obj = json_object();
    char *s;
    json_object_set_new(obj, "name", json_string("node"));
    json_object_set_new(obj, "n", json_integer(7));
    s = json_dumps(obj, JSON_COMPACT);
    printf("%s %s %d\n", jansson_version_str(), s ? s : "-",
           root ? (int)json_array_size(json_object_get(root, "a")) : -1);
    free(s);
    json_decref(obj);
    if (root) json_decref(root);
    return argc > 5;
}
'''

# Stage 1 (tuning pipeline): ten libraries, three releases each.
LIBS: dict[str, dict] = {
    "bzip2": {
        "vendor": "bzip", "product": "bzip2", "purl": "bzip2", "kind": "make",
        "make_targets": ["libbz2.a"], "libs": ["libbz2.a"], "headers": ["bzlib.h"], "program": BZIP2_PROG,
        "versions": {
            "1.0.5": "https://sourceware.org/pub/bzip2/bzip2-1.0.5.tar.gz",
            "1.0.6": "https://sourceware.org/pub/bzip2/bzip2-1.0.6.tar.gz",
            "1.0.8": "https://sourceware.org/pub/bzip2/bzip2-1.0.8.tar.gz",
        },
    },
    "xz": {
        "vendor": "tukaani", "product": "xz", "purl": "xz", "kind": "autotools",
        "configure": ["--disable-shared", "--enable-static", "--disable-xz", "--disable-xzdec",
                      "--disable-lzmadec", "--disable-lzmainfo", "--disable-scripts", "--disable-doc",
                      "--disable-nls"],
        "make_targets": [], "libs": ["liblzma.a"], "headers": ["lzma.h"], "program": XZ_PROG,
        "versions": {
            "5.2.10": "https://tukaani.org/xz/xz-5.2.10.tar.gz",
            "5.2.12": "https://tukaani.org/xz/xz-5.2.12.tar.gz",
            "5.4.6": "https://tukaani.org/xz/xz-5.4.6.tar.gz",
        },
    },
    "lz4": {
        "vendor": "lz4", "product": "lz4", "purl": "lz4", "kind": "make",
        "make_targets": ["-C", "lib", "liblz4.a"], "libs": ["liblz4.a"], "headers": ["lz4.h", "lz4hc.h"],
        "program": LZ4_PROG,
        "versions": {
            "1.9.3": "https://github.com/lz4/lz4/archive/refs/tags/v1.9.3.tar.gz",
            "1.9.4": "https://github.com/lz4/lz4/archive/refs/tags/v1.9.4.tar.gz",
            "1.10.0": "https://github.com/lz4/lz4/archive/refs/tags/v1.10.0.tar.gz",
        },
    },
    "expat": {
        "vendor": "libexpat_project", "product": "libexpat", "purl": "libexpat", "kind": "autotools",
        "configure": ["--enable-static", "--disable-shared", "--without-docbook", "--without-tests",
                      "--without-examples"],
        "make_targets": [], "libs": ["libexpat.a"], "headers": ["expat.h"], "program": EXPAT_PROG,
        "versions": {
            "2.2.10": "https://github.com/libexpat/libexpat/releases/download/R_2_2_10/expat-2.2.10.tar.gz",
            "2.5.0": "https://github.com/libexpat/libexpat/releases/download/R_2_5_0/expat-2.5.0.tar.xz",
            "2.6.4": "https://github.com/libexpat/libexpat/releases/download/R_2_6_4/expat-2.6.4.tar.xz",
        },
    },
    "cjson": {
        "vendor": "cjson_project", "product": "cjson", "purl": "cjson", "kind": "cmake",
        "cmake": ["-DENABLE_CJSON_TEST=OFF", "-DENABLE_CJSON_UTILS=OFF", "-DBUILD_SHARED_LIBS=OFF",
                  "-DENABLE_CJSON_UNINSTALL=OFF"],
        "libs": ["libcjson.a"], "headers": ["cJSON.h"], "program": CJSON_PROG,
        "versions": {
            "1.7.15": "https://github.com/DaveGamble/cJSON/archive/refs/tags/v1.7.15.tar.gz",
            "1.7.17": "https://github.com/DaveGamble/cJSON/archive/refs/tags/v1.7.17.tar.gz",
            "1.7.18": "https://github.com/DaveGamble/cJSON/archive/refs/tags/v1.7.18.tar.gz",
        },
    },
    "sqlite": {
        "vendor": "sqlite", "product": "sqlite", "purl": "sqlite", "kind": "autotools",
        "configure": ["--disable-shared", "--enable-static", "--disable-tcl", "--disable-readline"],
        "make_targets": ["libsqlite3.la"], "libs": ["libsqlite3.a"], "headers": ["sqlite3.h"],
        "program": SQLITE_PROG,
        "versions": {
            "3.42.0": "https://www.sqlite.org/2023/sqlite-autoconf-3420000.tar.gz",
            "3.46.0": "https://www.sqlite.org/2024/sqlite-autoconf-3460000.tar.gz",
            "3.45.3": "https://www.sqlite.org/2024/sqlite-autoconf-3450300.tar.gz",
        },
    },
    "mbedtls": {
        "vendor": "arm", "product": "mbed_tls", "purl": "mbedtls", "kind": "cmake",
        "cmake": ["-DENABLE_PROGRAMS=OFF", "-DENABLE_TESTING=OFF", "-DUSE_STATIC_MBEDTLS_LIBRARY=ON",
                  "-DUSE_SHARED_MBEDTLS_LIBRARY=OFF"],
        "libs": ["libmbedtls.a", "libmbedx509.a", "libmbedcrypto.a"],
        # GCC 14 flags a false array-bounds positive in ctr_drbg.c at -O2 on arm and aarch64; warnings are not errors here
        "cflags_extra": "-Wno-error -Wno-array-bounds -fomit-frame-pointer",
        "headers": ["mbedtls/ssl.h", "mbedtls/sha256.h"], "program": MBEDTLS_PROG,
        "versions": {
            "3.6.2": "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.2/mbedtls-3.6.2.tar.bz2",
            "3.6.4": "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.4/mbedtls-3.6.4.tar.bz2",
            "3.6.5": "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.5/mbedtls-3.6.5.tar.bz2",
        },
    },
    "libjpeg-turbo": {
        "vendor": "libjpeg-turbo", "product": "libjpeg-turbo", "purl": "libjpeg-turbo", "kind": "cmake",
        "cmake": ["-DENABLE_SHARED=OFF", "-DENABLE_STATIC=ON", "-DWITH_TURBOJPEG=OFF", "-DWITH_SIMD=OFF",
                  "-DWITH_JAVA=OFF", "-DWITH_TOOLS=OFF", "-DWITH_TESTS=OFF"],
        "libs": ["libjpeg.a"], "headers": ["jpeglib.h"], "program": JPEG_PROG,
        "versions": {
            "2.1.5.1": "https://github.com/libjpeg-turbo/libjpeg-turbo/archive/refs/tags/2.1.5.1.tar.gz",
            "3.0.2": "https://github.com/libjpeg-turbo/libjpeg-turbo/archive/refs/tags/3.0.2.tar.gz",
            "3.0.4": "https://github.com/libjpeg-turbo/libjpeg-turbo/archive/refs/tags/3.0.4.tar.gz",
        },
    },
    "pcre2": {
        "vendor": "pcre", "product": "pcre2", "purl": "pcre2", "kind": "autotools",
        "configure": ["--enable-static", "--disable-shared", "--enable-pcre2-8", "--disable-pcre2-16",
                      "--disable-pcre2-32", "--disable-jit", "--disable-pcre2grep-jit", "--disable-tests"],
        "make_targets": [], "libs": ["libpcre2-8.a"], "headers": ["pcre2.h"], "program": PCRE2_PROG,
        "versions": {
            "10.42": "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.42/pcre2-10.42.tar.gz",
            "10.44": "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.44/pcre2-10.44.tar.gz",
            "10.45": "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.45/pcre2-10.45.tar.gz",
        },
    },
    "jansson": {
        "vendor": "jansson_project", "product": "jansson", "purl": "jansson", "kind": "autotools",
        "configure": ["--enable-static", "--disable-shared"],
        "make_targets": [], "libs": ["libjansson.a"], "headers": ["jansson.h"], "program": JANSSON_PROG,
        "versions": {
            "2.13.1": "https://github.com/akheron/jansson/releases/download/v2.13.1/jansson-2.13.1.tar.gz",
            "2.14": "https://github.com/akheron/jansson/releases/download/v2.14/jansson-2.14.tar.gz",
            "2.14.1": "https://github.com/akheron/jansson/releases/download/v2.14.1/jansson-2.14.1.tar.gz",
        },
    },
}

# Libraries of stage 1, in build order.
STAGE1 = ["bzip2", "xz", "lz4", "expat", "cjson", "sqlite", "mbedtls", "libjpeg-turbo", "pcre2", "jansson"]

# ---- Stage 2 (batch 2): seven more libraries, three releases each ---------------------------------------------

ZLIB_PROG = r"""
#include <stdio.h>
#include <string.h>
#include "zlib.h"
static unsigned char in[8192], out[16384], back[8192];
int main(int argc, char **argv) {
    uLongf dl = sizeof out, bl = sizeof back;
    size_t i;
    for (i = 0; i < sizeof in; i++) in[i] = (unsigned char)('a' + (i * 5) % 26);
    int r1 = compress2(out, &dl, in, sizeof in, 9);
    int r2 = uncompress(back, &bl, out, dl);
    printf("%s %d %d %lu %lu\n", zlibVersion(), r1, r2, (unsigned long)dl, (unsigned long)bl);
    return argc > 5;
}
"""

ZSTD_PROG = r"""
#include <stdio.h>
#include "zstd.h"
static char in[8192], out[16384], back[8192];
int main(int argc, char **argv) {
    size_t i, n, d;
    for (i = 0; i < sizeof in; i++) in[i] = (char)('0' + (i % 7));
    n = ZSTD_compress(out, sizeof out, in, sizeof in, 5);
    d = ZSTD_decompress(back, sizeof back, out, n);
    printf("%u %zu %zu\n", ZSTD_versionNumber(), n, d);
    return argc > 5;
}
"""

CARES_PROG = r"""
#include <stdio.h>
#include "ares.h"
int main(int argc, char **argv) {
    int ver = 0, rc;
    ares_channel ch = NULL;
    ares_library_init(ARES_LIB_INIT_ALL);
    rc = ares_init(&ch);
    ares_version(&ver);
    printf("%d %d %s\n", ver, rc, ares_strerror(ARES_ENOTFOUND));
    if (ch) ares_destroy(ch);
    ares_library_cleanup();
    return argc > 5;
}
"""

NGHTTP2_PROG = r"""
#include <stdio.h>
#include <nghttp2/nghttp2.h>
int main(int argc, char **argv) {
    nghttp2_session *s = NULL;
    nghttp2_session_callbacks *cb = NULL;
    nghttp2_hd_deflater *def = NULL;
    nghttp2_info *info = nghttp2_version(0);
    nghttp2_session_callbacks_new(&cb);
    nghttp2_session_client_new(&s, cb, NULL);
    nghttp2_hd_deflate_new(&def, 4096);
    printf("%s %d\n", info->version_str, s != NULL);
    nghttp2_session_del(s);
    nghttp2_session_callbacks_del(cb);
    nghttp2_hd_deflate_del(def);
    return argc > 5;
}
"""

MHD_PROG = r"""
#include <stdio.h>
#include <microhttpd.h>
int main(int argc, char **argv) {
    const char *v = MHD_get_version();
    struct MHD_Daemon *d = MHD_start_daemon(MHD_NO_FLAG, 0, NULL, NULL, NULL, NULL,
                                            MHD_OPTION_END);
    printf("%s %d\n", v, d != NULL);
    if (d) MHD_stop_daemon(d);
    return argc > 5;
}
"""

TINYCBOR_PROG = r"""
#include <stdio.h>
#include <stdint.h>
#include "cbor.h"
int main(int argc, char **argv) {
    uint8_t buf[256];
    CborEncoder enc, map;
    CborParser parser;
    CborValue it;
    CborError err;
    size_t len;
    cbor_encoder_init(&enc, buf, sizeof buf, 0);
    cbor_encoder_create_map(&enc, &map, 2);
    cbor_encode_text_stringz(&map, "name");
    cbor_encode_text_stringz(&map, "device");
    cbor_encode_text_stringz(&map, "count");
    cbor_encode_int(&map, 42);
    cbor_encoder_close_container(&enc, &map);
    len = cbor_encoder_get_buffer_size(&enc, buf);
    err = cbor_parser_init(buf, len, 0, &parser, &it);
    err |= cbor_value_validate_basic(&it);
    printf("%zu %d\n", len, (int)err);
    return argc > 5;
}
"""

LUA_PROG = r"""
#include <stdio.h>
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
int main(int argc, char **argv) {
    lua_State *L = luaL_newstate();
    int rc;
    luaL_openlibs(L);
    rc = luaL_dostring(L, "local t = {} for i = 1, 50 do t[#t + 1] = i * i end return #t");
    lua_getglobal(L, "_VERSION");
    printf("%s %d %d\n", lua_tostring(L, -1), rc, (int)lua_tointeger(L, -2));
    lua_close(L);
    return argc > 5;
}
"""

LIBS.update({
    "zlib": {
        "vendor": "zlib", "product": "zlib", "purl": "zlib", "kind": "zlib",
        "libs": ["libz.a"], "headers": ["zlib.h"], "program": ZLIB_PROG,
        "versions": {
            "1.2.13": "https://github.com/madler/zlib/releases/download/v1.2.13/zlib-1.2.13.tar.gz",
            "1.3": "https://github.com/madler/zlib/releases/download/v1.3/zlib-1.3.tar.gz",
            "1.3.1": "https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz",
        },
    },
    "zstd": {
        "vendor": "facebook", "product": "zstandard", "purl": "zstd", "kind": "make",
        "make_targets": ["-C", "lib", "libzstd.a"], "libs": ["libzstd.a"], "headers": ["zstd.h"],
        "program": ZSTD_PROG,
        "versions": {
            "1.5.5": "https://github.com/facebook/zstd/releases/download/v1.5.5/zstd-1.5.5.tar.gz",
            "1.5.6": "https://github.com/facebook/zstd/releases/download/v1.5.6/zstd-1.5.6.tar.gz",
            "1.5.7": "https://github.com/facebook/zstd/releases/download/v1.5.7/zstd-1.5.7.tar.gz",
        },
    },
    "c-ares": {
        "vendor": "c-ares_project", "product": "c-ares", "purl": "c-ares", "kind": "autotools",
        "configure": ["--disable-shared", "--enable-static", "--disable-tests"],
        "make_targets": [], "libs": ["libcares.a"], "headers": ["ares.h"], "program": CARES_PROG,
        "versions": {
            "1.19.1": "https://github.com/c-ares/c-ares/releases/download/cares-1_19_1/c-ares-1.19.1.tar.gz",
            "1.22.0": "https://github.com/c-ares/c-ares/releases/download/cares-1_22_0/c-ares-1.22.0.tar.gz",
            "1.34.3": "https://github.com/c-ares/c-ares/releases/download/v1.34.3/c-ares-1.34.3.tar.gz",
        },
    },
    "nghttp2": {
        "vendor": "nghttp2", "product": "nghttp2", "purl": "nghttp2", "kind": "autotools",
        "configure": ["--enable-lib-only", "--disable-shared", "--enable-static"],
        "make_targets": [], "libs": ["libnghttp2.a"], "headers": ["nghttp2/nghttp2.h"], "program": NGHTTP2_PROG,
        "versions": {
            "1.58.0": "https://github.com/nghttp2/nghttp2/releases/download/v1.58.0/nghttp2-1.58.0.tar.xz",
            "1.61.0": "https://github.com/nghttp2/nghttp2/releases/download/v1.61.0/nghttp2-1.61.0.tar.xz",
            "1.64.0": "https://github.com/nghttp2/nghttp2/releases/download/v1.64.0/nghttp2-1.64.0.tar.xz",
        },
    },
    "libmicrohttpd": {
        "vendor": "gnu", "product": "libmicrohttpd", "purl": "libmicrohttpd", "kind": "autotools",
        "configure": ["--disable-shared", "--enable-static", "--disable-doc", "--disable-examples",
                      "--disable-curl", "--disable-https", "--without-libcurl"],
        "make_targets": [], "libs": ["libmicrohttpd.a"], "headers": ["microhttpd.h"], "program": MHD_PROG,
        "versions": {
            "0.9.75": "https://ftp.gnu.org/gnu/libmicrohttpd/libmicrohttpd-0.9.75.tar.gz",
            "0.9.77": "https://ftp.gnu.org/gnu/libmicrohttpd/libmicrohttpd-0.9.77.tar.gz",
            "1.0.1": "https://ftp.gnu.org/gnu/libmicrohttpd/libmicrohttpd-1.0.1.tar.gz",
        },
    },
    "tinycbor": {
        "vendor": "intel", "product": "tinycbor", "purl": "tinycbor", "kind": "make",
        "make_targets": ["lib/libtinycbor.a"],
        "libs": ["libtinycbor.a"], "headers": ["cbor.h"], "program": TINYCBOR_PROG,
        "versions": {
            "0.5.1": "https://github.com/intel/tinycbor/archive/refs/tags/v0.5.1.tar.gz",
            "0.6.0": "https://github.com/intel/tinycbor/archive/refs/tags/v0.6.0.tar.gz",
            "0.6.1": "https://github.com/intel/tinycbor/archive/refs/tags/v0.6.1.tar.gz",
        },
    },
    "lua": {
        "vendor": "lua", "product": "lua", "purl": "lua", "kind": "make",
        "make_targets": ["-C", "src", "liblua.a"], "ar_flags": "rcu",
        "libs": ["liblua.a"], "headers": ["lua.h", "lauxlib.h", "lualib.h"], "program": LUA_PROG,
        "versions": {
            "5.4.4": "https://www.lua.org/ftp/lua-5.4.4.tar.gz",
            "5.4.6": "https://www.lua.org/ftp/lua-5.4.6.tar.gz",
            "5.4.7": "https://www.lua.org/ftp/lua-5.4.7.tar.gz",
        },
    },
})

# batch 2 (stage 2): built after stage 1
STAGE2 = ["zlib", "zstd", "c-ares", "nghttp2", "libmicrohttpd", "tinycbor", "lua"]

