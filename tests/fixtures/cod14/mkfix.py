#!/usr/bin/env python3
"""Small fixture set for tests/fixtures/cod14 (run in WSL): python3 mkfix.py <outdir>. Writes expect.json."""
import hashlib, json, os, random, shutil, struct, subprocess, sys, zlib

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
W = "/tmp/mkfix14"
shutil.rmtree(W, ignore_errors=True)
os.makedirs(W)
rnd = random.Random(14)
words = [bytes(rnd.choice(b"abcdefghijklmnopqrstuvwxyz") for _ in range(rnd.randint(2, 8))) for _ in range(60)]
TEXT = b" ".join(rnd.choice(words) for _ in range(2500))[:12000]
RAND = bytes(rnd.getrandbits(8) for _ in range(3000))
SRC = TEXT + RAND
ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00\xb7\x00" + bytes(rnd.getrandbits(8) for _ in range(2000)) * 2
sha = lambda b: hashlib.sha256(b).hexdigest()
exp = {}


def sh(*a, inp=None, cwd=None):
    r = subprocess.run(list(a), input=inp, capture_output=True, cwd=cwd)
    assert r.returncode == 0, (a, r.stderr[-200:])
    return r.stdout


def put(name, data, want):
    open(os.path.join(OUT, name), "wb").write(data)
    exp[name] = want


S = {"stream": sha(SRC)}
put("lz4-legacy.lz4", sh("lz4", "-c", "-l", inp=SRC), S)
put("lz4-b4d-csize.lz4", sh("lz4", "-c", "-B4", "-BD", "--content-size", "-BX", inp=SRC), S)
skip = struct.pack("<II", 0x184D2A50, 11) + b"hello world"
a, b = sh("lz4", "-c", inp=TEXT), sh("lz4", "-c", inp=RAND)
put("lz4-skip-concat.lz4", skip + a + skip + b, {"stream": sha(SRC)})
put("lz4-legacy-concat.lz4", sh("lz4", "-c", "-l", inp=TEXT) + sh("lz4", "-c", "-l", inp=RAND), S)
zskip = struct.pack("<II", 0x184D2A5E, 20) + bytes(20)
za, zb = sh("zstd", "-c", inp=TEXT), sh("zstd", "-c", "--no-check", inp=RAND)
put("zstd-skip-concat.zst", zskip + za + zskip + zb, S)
full = sh("zstd", "-c", "-19", inp=TEXT * 4)
WT = b" ".join(rnd.choice(words) for _ in range(30000))
put("zstd-cut-first-block.zst", sh("zstd", "-c", "-1", "--no-check", inp=WT)[:9000], {"cut": True})
put("lzip-multi.lz", sh("lzip", "-c", inp=TEXT) + sh("lzip", "-c", "-0", inp=RAND), S)
put("xz-arm64.xz", sh("xz", "-c", "--arm64", "--lzma2=preset=4", inp=ELF * 3), {"stream": sha(ELF * 3)})
put("xz-sparc.xz", sh("xz", "-c", "--sparc", "--lzma2=preset=4", inp=ELF * 3), {"stream": sha(ELF * 3)})
put("xz-blocks-sha256.xz", sh("xz", "-c", "--block-size=4096", "--check=sha256", inp=SRC), S)
put("xz-concat-pad.xz", sh("xz", "-c", inp=TEXT) + bytes(8) + sh("xz", "-c", "--check=none", inp=RAND), S)
put("bz2-multi.bz2", sh("bzip2", "-c", inp=TEXT) + sh("bzip2", "-c", "-1", inp=RAND), S)


def gz(data, flags, extra=b"", name=b"", comment=b""):
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = co.compress(data) + co.flush()
    h = b"\x1f\x8b\x08" + bytes([flags]) + struct.pack("<IBB", 0, 2, 3)
    if flags & 4: h += struct.pack("<H", len(extra)) + extra
    if flags & 8: h += name + b"\0"
    if flags & 16: h += comment + b"\0"
    if flags & 2: h += struct.pack("<H", zlib.crc32(h) & 0xFFFF)
    return h + body + struct.pack("<II", zlib.crc32(data), len(data))


sub = struct.pack("<2sH", b"AB", 5) + b"12345" + struct.pack("<2sH", b"RA", 0)
put("gzip-flags-multi.gz", gz(TEXT, 2 | 4 | 8 | 16, sub, b"orig.txt", b"a comment") + gz(RAND, 4, sub) + gz(b"", 0), S)
put("pigz-independent.gz", sh("pigz", "-c", "-i", "-b", "32", inp=SRC * 4), {"stream": sha(SRC * 4)})
put("compress-b12.Z", sh("compress", "-c", "-b", "12", inp=TEXT), {"stream": sha(TEXT)})
put("empty.Z", sh("compress", "-c", "-f", inp=b""), {"stream": sha(b"")})
p = os.path.join(W, "src.bin"); open(p, "wb").write(SRC)
put("lzop-crc32.lzo", sh("lzop", "-c", "--crc32", "-9", p), S)

# archives
tree = os.path.join(W, "tree")
F = {"a.txt": TEXT, "dir/b.bin": RAND, "dir/sub/c": b"short\n", "empty": b"", "elf": ELF,
     "very/" + "long-directory-name-0123456789/" * 4 + "f" + "x" * 50: b"long path\n"}
for k, v in F.items():
    fp = os.path.join(tree, k); os.makedirs(os.path.dirname(fp), exist_ok=True); open(fp, "wb").write(v)
with open(os.path.join(tree, "sparse"), "wb") as f:
    f.write(b"head"); f.seek(1 << 20); f.write(b"tail-data" * 5); f.seek(3 << 20); f.write(b"end")
F["sparse"] = open(os.path.join(tree, "sparse"), "rb").read()
os.symlink("a.txt", os.path.join(tree, "link"))
A = {k: sha(v) for k, v in F.items()}
A["link"] = "symlink:a.txt"
L = sorted(os.listdir(tree))
put("pax-sparse10.tar", sh("tar", "-c", "--format=pax", "-S", "--sparse-version=1.0", *L, cwd=tree), {"arch": A})
put("gnu-sparse.tar", sh("tar", "-c", "--format=gnu", "-S", *L, cwd=tree), {"arch": A})
lst = b"\n".join(x for x in sh("find", ".", "-mindepth", "1", cwd=tree).replace(b"./", b"").split(b"\n") if x != b"sparse")
A2 = {k: v for k, v in A.items() if k != "sparse"}
put("crc.cpio", sh("cpio", "-o", "-H", "crc", "--quiet", inp=lst, cwd=tree), {"arch": A2})
put("odc.cpio", sh("cpio", "-o", "-H", "odc", "--quiet", inp=lst, cwd=tree), {"arch": A2})
ad = os.path.join(W, "ar"); os.makedirs(ad)
ARF = {"short.o": b"abc" * 50, "a-quite-long-member-name-over-16-chars.o": b"hello long\n" * 30, "odd.o": b"odd!" * 5 + b"x"}
for k, v in ARF.items(): open(os.path.join(ad, k), "wb").write(v)
sh("ar", "rcs", os.path.join(OUT, "long-names.a"), *sorted(ARF), cwd=ad)
exp["long-names.a"] = {"arch": {k: sha(v) for k, v in ARF.items()}}
# zip: streamed (data descriptors) and zip64
zd = os.path.join(W, "zip"); os.makedirs(zd)
open(os.path.join(zd, "a.txt"), "wb").write(TEXT); open(os.path.join(zd, "b.bin"), "wb").write(RAND)
put("zip-datadesc.zip", subprocess.run("zip -q -r - a.txt b.bin | cat", shell=True, cwd=zd, capture_output=True).stdout, {"arch": {"a.txt": sha(TEXT), "b.bin": sha(RAND)}})
os.makedirs(os.path.join(zd, "o"), exist_ok=True)
sh("zip", "-q", "-fz", os.path.join(OUT, "zip64.zip"), "a.txt", "b.bin", cwd=zd)
exp["zip64.zip"] = {"arch": {"a.txt": sha(TEXT), "b.bin": sha(RAND)}}
# deb / rpm
root = os.path.join(W, "deb"); os.makedirs(os.path.join(root, "DEBIAN")); os.makedirs(os.path.join(root, "usr/share/acme"))
open(os.path.join(root, "DEBIAN/control"), "w").write("Package: acme-codec\nVersion: 1.2.3-1\nArchitecture: all\nMaintainer: Acme <a@example.invalid>\nDescription: test\n")
ln = "usr/share/acme/" + "long-file-name-" * 8 + ".dat"
open(os.path.join(root, "usr/share/acme/a.txt"), "wb").write(TEXT); open(os.path.join(root, ln), "wb").write(b"L" * 300)
DE = {"usr/share/acme/a.txt": sha(TEXT), ln: sha(b"L" * 300)}
for z in ("xz", "zstd"):
    sh("dpkg-deb", "--build", "--root-owner-group", f"-Z{z}", "--uniform-compression", root, os.path.join(OUT, f"uniform-{z}.deb"))
    exp[f"uniform-{z}.deb"] = {"arch": DE}
top = os.path.join(W, "rpm")
for d in ("BUILD", "RPMS", "SPECS", "SOURCES", "SRPMS", "BUILDROOT"): os.makedirs(os.path.join(top, d))
os.makedirs(os.path.join(top, "payload"))
open(os.path.join(top, "payload", "a.txt"), "wb").write(TEXT); open(os.path.join(top, "payload", "b.bin"), "wb").write(RAND)
open(os.path.join(top, "SPECS/a.spec"), "w").write(f"Name: acme-codec\nVersion: 1.0\nRelease: 1\nSummary: t\nLicense: MIT\nBuildArch: noarch\n%description\nt\n%install\nmkdir -p %{{buildroot}}/opt/acme\ncp -a {top}/payload/. %{{buildroot}}/opt/acme/\n%files\n/opt/acme\n")
gh = os.path.join(W, "gnupg"); os.makedirs(gh, mode=0o700)
env = dict(os.environ, GNUPGHOME=gh)
subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-generate-key", "Acme Test <t@example.invalid>", "rsa2048", "sign", "never"], env=env, capture_output=True, check=True)
for tag, mac in (("zstd", "w19.zstdio"), ("xz", "w6.xzdio"), ("lzma", "w9.lzdio"), ("bzip2", "w9.bzdio")):
    sh("rpmbuild", "-bb", "--define", f"_topdir {top}", "--define", f"_binary_payload {mac}", "--define", "debug_package %{nil}", os.path.join(top, "SPECS/a.spec"))
    for root_, _, fs in os.walk(os.path.join(top, "RPMS")):
        for f in fs:
            dst = os.path.join(OUT, f"payload-{tag}.rpm"); shutil.copy(os.path.join(root_, f), dst); os.remove(os.path.join(root_, f))
    exp[f"payload-{tag}.rpm"] = {"arch": {"opt/acme/a.txt": sha(TEXT), "opt/acme/b.bin": sha(RAND)}}
    if tag == "zstd":
        dst = os.path.join(OUT, "signed-zstd.rpm"); shutil.copy(os.path.join(OUT, "payload-zstd.rpm"), dst)
        r = subprocess.run(["rpmsign", "--addsign", "--define", "_gpg_name Acme Test", "--define", f"_gpg_path {gh}", "--define", "__gpg /usr/bin/gpg", dst], env=env, capture_output=True)
        assert r.returncode == 0, r.stderr
        exp["signed-zstd.rpm"] = exp["payload-zstd.rpm"]
json.dump(exp, open(os.path.join(OUT, "expect.json"), "w"), indent=1, sort_keys=True)
print(len(exp), sum(os.path.getsize(os.path.join(OUT, f)) for f in os.listdir(OUT)))
