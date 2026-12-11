"""Dump the (part, vendor, product) -> number of distinct CVEs table from a firmbom vulndb, as a small TSV the
CPE checker (tools/check_cpes.py) reads.  NVD's own CPE dictionary is not needed: the question the checker asks
is "does NVD file CVEs under this vendor:product", which the vulndb's cpe table answers.

    python tools/build_nvd_products.py <vulndb.sqlite> <out.tsv>
"""
import sqlite3
import sys

db, out = sys.argv[1], sys.argv[2]
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
rows = con.execute("SELECT part, vendor, product, COUNT(DISTINCT cve) FROM cpe GROUP BY part, vendor, product")
with open(out, "w", encoding="utf-8", newline="\n") as f:
    n = 0
    for part, vendor, product, cves in rows:
        f.write(f"{part}\t{vendor}\t{product}\t{cves}\n")
        n += 1
print(n, "vendor:product pairs ->", out)
