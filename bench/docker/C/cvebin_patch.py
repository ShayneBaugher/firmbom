# Patch for cve-bin-tool 3.4 inside the baseline image: its NVD "countsbystatus" dashboard call is informational only,
# but NVD now answers that URL with an HTML page, which aborts the whole update. The count is tolerated instead.
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
start = s.index("    async def nvd_count_metadata(session):")
end = s.index("    @staticmethod\n    def convert_date_to_nvd_date_api2")
new = '''    async def nvd_count_metadata(session):
        """Returns CVE Status count from NVD (informational; tolerant of a non-JSON dashboard reply)"""
        cve_count = {"Total": 0, "Rejected": 0, "Received": 0}
        try:
            async with await session.get(
                NVD_CVE_STATUS, params={"reporttype": "countsbystatus"}, raise_for_status=True
            ) as response:
                data = await response.json()
                for key in data["vulnsByStatusCounts"]:
                    cve_count[key["name"]] = int(key["count"])
        except Exception:
            # dashboard unavailable: take the total from the API itself (a one-result page)
            async with await session.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0", params={"resultsPerPage": 1}, raise_for_status=True
            ) as response:
                total = int((await response.json())["totalResults"])
            cve_count["Total"] = total
        return cve_count

'''
open(p, "w", encoding="utf-8").write(s[:start] + new + s[end:])
print("patched", p)

