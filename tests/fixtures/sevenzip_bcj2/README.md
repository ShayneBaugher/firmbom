# 7z BCJ2 fixtures

x86 .exe stored with 7-Zip's BCJ2 filter (four-stream: main, call, jump, range coder) and different coders on
the streams; `bcj_lzma1.7z` holds the same file through the plain BCJ (x86) filter and is the reference output.

Source: libarchive test suite, `libarchive/test/test_read_format_7zip_<name>.7z.uu`
(https://github.com/libarchive/libarchive), decoded from uuencode. Licence: BSD-2-Clause (libarchive COPYING).
The archived file is a small x86 test executable (27328 bytes, member `x86exe`).
