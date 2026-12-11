#!/usr/bin/env python3
"""domainscope - passive domain reconnaissance from the command line.

Collects public information about a domain without touching anything
beyond normal public lookups:
  * DNS records        (DNS-over-HTTPS, Cloudflare)
  * Registration data  (RDAP, the modern WHOIS)
  * Subdomains         (certificate transparency logs via crt.sh)
  * HTTP security headers of the main site

Standard library only. Use it on domains you own or are authorised to assess.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

try:  # optional: use the OS certificate store (fixes TLS errors on some Windows setups)
    import truststore

    truststore.inject_into_ssl()
except ImportError:
    pass

__version__ = "0.1.0"

UA = f"domainscope/{__version__}"
TIMEOUT = 20
DNS_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]
SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


def fetch(url: str, accept: str = "application/json", method: str = "GET"):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA, "Accept": accept})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.status, dict((k.lower(), v) for k, v in resp.headers.items()), resp.read()


def fetch_json(url: str):
    return json.loads(fetch(url)[2].decode("utf-8", "replace"))


# --- modules -----------------------------------------------------------------

def dns_records(domain: str) -> dict:
    def one(rtype):
        q = urllib.parse.urlencode({"name": domain, "type": rtype})
        try:
            data = json.loads(fetch(f"https://cloudflare-dns.com/dns-query?{q}", accept="application/dns-json")[2])
            return rtype, [a["data"] for a in data.get("Answer", []) if a.get("type") == TYPE_CODES[rtype]]
        except Exception as e:  # noqa: BLE001
            return rtype, {"error": str(e)}

    with ThreadPoolExecutor(max_workers=len(DNS_TYPES)) as pool:
        return {k: v for k, v in pool.map(one, DNS_TYPES) if v}


HOSTNAME = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")
TYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def rdap(domain: str) -> dict:
    data = fetch_json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}")
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in ent.get("vcardArray", [None, []])[1]:
                if item[0] == "fn":
                    registrar = item[3]
    return {
        "registrar": registrar,
        "created": events.get("registration"),
        "updated": events.get("last changed"),
        "expires": events.get("expiration"),
        "status": data.get("status", []),
        "nameservers": [ns.get("ldhName", "").lower() for ns in data.get("nameservers", [])],
    }


def subdomains(domain: str) -> list[str]:
    q = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    for attempt in range(3):  # crt.sh is often overloaded; retry with backoff
        try:
            data = fetch_json(f"https://crt.sh/?{q}")
            break
        except (urllib.error.HTTPError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(2 * (attempt + 1))
    found = set()
    for row in data:
        for name in row.get("name_value", "").splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith("." + domain) and HOSTNAME.fullmatch(name):
                found.add(name)
    return sorted(found)


def http_headers(domain: str) -> dict:
    try:
        status, headers, _ = fetch(f"https://{domain}", accept="text/html", method="GET")
    except urllib.error.HTTPError as e:
        status, headers = e.code, dict((k.lower(), v) for k, v in e.headers.items())
    return {
        "status": status,
        "server": headers.get("server"),
        "present": {h: headers[h] for h in SECURITY_HEADERS if h in headers},
        "missing": [h for h in SECURITY_HEADERS if h not in headers],
    }


MODULES = {"dns": dns_records, "rdap": rdap, "subdomains": subdomains, "headers": http_headers}


# --- output ------------------------------------------------------------------

def c(text, code):
    return f"\033[{code}m{text}\033[0m" if sys.stdout.isatty() else text


def print_report(domain: str, results: dict) -> None:
    print(c(f"\n== domainscope report: {domain} ==", "1;36"))
    for name, data in results.items():
        print(c(f"\n[{name}]", "1;33"))
        if isinstance(data, dict) and "error" in data and len(data) == 1:
            print(c(f"  error: {data['error']}", "31"))
        elif name == "subdomains":
            print(f"  {len(data)} found")
            for s in data:
                print(f"  - {s}")
        elif name == "headers":
            print(f"  status: {data['status']}   server: {data['server']}")
            for h, v in data["present"].items():
                print(c(f"  + {h}: {v[:80]}", "32"))
            for h in data["missing"]:
                print(c(f"  - {h} (missing)", "31"))
        else:
            for k, v in data.items():
                if isinstance(v, list):
                    print(f"  {k}:")
                    for item in v:
                        print(f"    {item}")
                else:
                    print(f"  {k}: {v}")
    print()


def run(domain: str, modules: list[str]) -> dict:
    def go(name):
        try:
            return name, MODULES[name](domain)
        except Exception as e:  # noqa: BLE001
            return name, {"error": str(e)}

    with ThreadPoolExecutor(max_workers=len(modules)) as pool:
        return dict(pool.map(go, modules))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="domainscope", description="Passive domain reconnaissance.")
    p.add_argument("domain", help="target domain, e.g. example.com")
    p.add_argument("-m", "--modules", default=",".join(MODULES),
                   help=f"comma-separated modules (default: all): {', '.join(MODULES)}")
    p.add_argument("-j", "--json", action="store_true", help="print JSON instead of a report")
    p.add_argument("-o", "--output", help="also save JSON results to this file")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    domain = args.domain.lower().strip().removeprefix("https://").removeprefix("http://").split("/")[0]
    modules = [m.strip() for m in args.modules.split(",") if m.strip()]
    bad = [m for m in modules if m not in MODULES]
    if bad:
        p.error(f"unknown module(s): {', '.join(bad)}")

    results = run(domain, modules)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({"domain": domain, "results": results}, f, indent=2)
    if args.json:
        print(json.dumps({"domain": domain, "results": results}, indent=2))
    else:
        print_report(domain, results)
    return 0


if __name__ == "__main__":
    sys.exit(main())
