"""Import an nmap XML scan and look up known CVEs for the detected service versions.

domainscope does NOT scan anything. You run nmap yourself, against systems you are
authorised to test, with version detection and XML output:

    nmap -sV -oX scan.xml <target>

then: domainscope --import-nmap scan.xml

CVE data comes from the NIST National Vulnerability Database (NVD) API 2.0.
Without an API key NVD allows ~5 requests per 30 seconds, so lookups are paced.
Set the NVD_API_KEY environment variable (free from nvd.nist.gov) to go faster.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = "domainscope-nmap/0.5"
MAX_CVES = 10  # per service, highest severity first


def parse_nmap_xml(path: str) -> list[dict]:
    """Return hosts with their open ports and detected services."""
    root = ET.parse(path).getroot()
    if root.tag != "nmaprun":
        raise ValueError("not an nmap XML file (expected <nmaprun>); create one with nmap -oX")
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        # explicit None checks: an Element with no children is falsy, so `or` would skip it
        addr = next((a for a in (host.find("address[@addrtype='ipv4']"),
                                 host.find("address[@addrtype='ipv6']"),
                                 host.find("address")) if a is not None), None)
        names = [h.get("name") for h in host.findall("hostnames/hostname") if h.get("name")]
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            svc = svc if svc is not None else ET.Element("service")
            ports.append({
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "service": svc.get("name"),
                "product": svc.get("product"),
                "version": svc.get("version"),
                "extrainfo": svc.get("extrainfo"),
                "cpes": [c.text for c in svc.findall("cpe") if c.text],
            })
        hosts.append({"address": addr.get("addr") if addr is not None else None,
                      "hostnames": names, "ports": ports})
    return hosts


def cpe22_to_23(cpe: str) -> str | None:
    """cpe:/a:apache:http_server:2.4.49 -> cpe:2.3:a:apache:http_server:2.4.49 (prefix match)."""
    if not cpe.startswith("cpe:/"):
        return None
    parts = cpe[5:].split(":")
    if len(parts) < 4 or not parts[3]:  # no version -> too vague to look up
        return None
    return "cpe:2.3:" + ":".join(parts[:4])


def _nvd_get(params: dict) -> dict:
    headers = {"User-Agent": UA}
    key = os.environ.get("NVD_API_KEY")
    if key:
        headers["apiKey"] = key
    url = f"{NVD_URL}?{urllib.parse.urlencode(params)}"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=90) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 503) and attempt < 2:  # rate limited: back off
                time.sleep(10 * (attempt + 1))
                continue
            raise
        except (TimeoutError, urllib.error.URLError):  # NVD is often slow: retry
            if attempt == 2:
                raise
            time.sleep(5)


def _severity(cve: dict) -> tuple[float, str]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0]["cvssData"]
            sev = data.get("baseSeverity") or metrics[key][0].get("baseSeverity", "")
            return float(data.get("baseScore", 0)), sev
    return 0.0, "UNKNOWN"


def _vkey(v: str):
    """Version sort key: '8.2p1' -> ((1,8),(1,2),(0,'p'),(1,1)). Numbers compare numerically."""
    return tuple((1, int(t)) if t.isdigit() else (0, t) for t in re.findall(r"\d+|[a-z]+", v.lower()))


def _affects(cve: dict, vendor: str, product: str, version: str) -> bool:
    """True only if one of the CVE's vulnerable CPE entries really covers this exact version."""
    target = _vkey(version)
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = m.get("criteria", "").split(":")
                if len(parts) < 7 or parts[3] != vendor or parts[4] != product:
                    continue
                ver, upd = parts[5], parts[6]
                if ver not in ("*", "-"):
                    full = ver + (upd if upd not in ("*", "-", "") else "")
                    if _vkey(full) == target or (upd == "*" and _vkey(ver) == target):
                        return True
                    continue
                # wildcard version: only counts when bounded by a version range
                bounds = [(k, m[k]) for k in ("versionStartIncluding", "versionStartExcluding",
                                              "versionEndIncluding", "versionEndExcluding") if k in m]
                if not bounds:
                    continue
                ok = True
                for k, b in bounds:
                    b = _vkey(b)
                    ok &= {"versionStartIncluding": target >= b, "versionStartExcluding": target > b,
                           "versionEndIncluding": target <= b, "versionEndExcluding": target < b}[k]
                if ok:
                    return True
    return False


def lookup_cves(cpe23: str) -> dict:
    _, _, _, vendor, product, version = cpe23.split(":")[:6]
    items, start = [], 0
    while True:  # NVD returns at most 2000 per page
        data = _nvd_get({"virtualMatchString": f"cpe:2.3:a:{vendor}:{product}",
                         "resultsPerPage": "2000", "startIndex": str(start)})
        items += data.get("vulnerabilities", [])
        start += 2000
        if start >= data.get("totalResults", 0):
            break
        time.sleep(0.7 if os.environ.get("NVD_API_KEY") else 6.5)
    cves = []
    for item in items:
        cve = item["cve"]
        if not _affects(cve, vendor, product, version):
            continue
        score, sev = _severity(cve)
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        desc = " ".join(desc.split())  # collapse newlines/extra spaces from NVD text
        cves.append({"id": cve["id"], "score": score, "severity": sev,
                     "summary": desc[:160] + ("..." if len(desc) > 160 else ""),
                     "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}"})
    cves.sort(key=lambda c: c["score"], reverse=True)
    return {"total": len(cves), "top": cves[:MAX_CVES]}


def import_nmap(path: str, cve_lookup: bool = True, progress=None) -> dict:
    hosts = parse_nmap_xml(path)
    delay = 0.7 if os.environ.get("NVD_API_KEY") else 6.5
    cache, first = {}, True
    for host in hosts:
        for port in host["ports"]:
            port["vulns"] = None
            if not cve_lookup:
                continue
            cpe23 = next((c for c in map(cpe22_to_23, port["cpes"]) if c), None)
            if not cpe23:
                port["vulns"] = {"skipped": "no versioned CPE from nmap (run with -sV)"}
                continue
            if cpe23 not in cache:
                if not first:
                    time.sleep(delay)
                first = False
                if progress:
                    progress(f"looking up {cpe23} ...")
                try:
                    cache[cpe23] = {"cpe": cpe23, **lookup_cves(cpe23)}
                except Exception as e:  # noqa: BLE001
                    cache[cpe23] = {"cpe": cpe23, "error": str(e)}
            port["vulns"] = cache[cpe23]
    return {"source": os.path.basename(path), "hosts": hosts}
