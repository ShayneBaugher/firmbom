"""Ask NVD's CPE API about vendor:product pairs (and, with --keyword, which pairs match a name).

The checker reads NVD's CVE data, which says nothing about a product NVD lists but no CVE names.  The CPE
dictionary does.  The public API allows 5 requests per 30 s without a key, so this is slow by design; results are
cached in a JSON file.

    python tools/nvd_dictionary_probe.py cache.json vendor:product [vendor:product ...]
        -> cache[vendor:product] = number of CPE names NVD's dictionary lists for it
    python tools/nvd_dictionary_probe.py --keyword cache.json term [term ...]
        -> cache[term] = {"vendor:product": count, ...} for the first 100 dictionary names matching the term

Only public project names are sent.
"""
import collections
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path


def get(url):
    for _ in range(4):
        try:
            with urllib.request.urlopen(url, timeout=60) as f:
                return json.load(f)
        except Exception:  # rate limit / transient
            time.sleep(30)
    return None


def main(argv):
    keyword = argv and argv[0] == "--keyword"
    if keyword:
        argv = argv[1:]
    cache_path = Path(argv[0])
    cache = json.loads(cache_path.read_text(encoding="utf-8")) if cache_path.exists() else {}
    for item in dict.fromkeys(argv[1:]):
        if item in cache:
            continue
        if keyword:
            d = get("https://services.nvd.nist.gov/rest/json/cpes/2.0?" +
                    urllib.parse.urlencode({"keywordSearch": item, "resultsPerPage": 100}))
            cnt = collections.Counter()
            for p in (d or {}).get("products", []):
                f = p["cpe"]["cpeName"].replace("\\:", "\x00").split(":")
                cnt[f"{f[3]}:{f[4]}".replace("\x00", ":")] += 1
            cache[item] = dict(cnt.most_common(8)) if d else None
        else:
            v, p = item.split(":", 1)
            d = get("https://services.nvd.nist.gov/rest/json/cpes/2.0?" + urllib.parse.urlencode(
                {"cpeMatchString": f"cpe:2.3:*:{v}:{p}:*:*:*:*:*:*:*:*", "resultsPerPage": 1}))
            cache[item] = d["totalResults"] if d else None
        cache_path.write_text(json.dumps(cache, indent=1, sort_keys=True), encoding="utf-8")
        print(item, cache[item], flush=True)
        time.sleep(8)


if __name__ == "__main__":
    main(sys.argv[1:])
