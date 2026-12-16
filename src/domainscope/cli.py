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
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

try:  # optional: use the OS certificate store (fixes TLS errors on some Windows setups)
    import truststore

    truststore.inject_into_ssl()
except ImportError:
    pass

__version__ = "0.6.0"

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


def tls_cert(domain: str) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((domain, 443), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=domain) as tls:
            cert = tls.getpeercert()
            version = tls.version()
    flat = lambda rdns: {k: v for rdn in rdns for k, v in rdn}  # noqa: E731
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days_left = (expires - datetime.now(timezone.utc)).days
    return {
        "subject": flat(cert.get("subject", ())).get("commonName"),
        "issuer": flat(cert.get("issuer", ())).get("organizationName"),
        "valid_from": cert.get("notBefore"),
        "expires": cert.get("notAfter"),
        "days_left": days_left,
        "protocol": version,
        "sans": sorted(v for k, v in cert.get("subjectAltName", ()) if k == "DNS"),
    }


def _txt(name: str) -> list[str]:
    q = urllib.parse.urlencode({"name": name, "type": "TXT"})
    data = json.loads(fetch(f"https://cloudflare-dns.com/dns-query?{q}", accept="application/dns-json")[2])
    return [a["data"].replace('" "', "").strip('"') for a in data.get("Answer", []) if a.get("type") == 16]


def email_security(domain: str) -> dict:
    spf = [r for r in _txt(domain) if r.lower().startswith("v=spf1")]
    dmarc = [r for r in _txt(f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    issues = []
    if not spf:
        issues.append("no SPF record: anyone can spoof mail from this domain")
    elif len(spf) > 1:
        issues.append("multiple SPF records (invalid, receivers may ignore all of them)")
    elif spf[0].rstrip().endswith("+all"):
        issues.append("SPF ends in +all: authorises every server on the internet")
    elif spf[0].rstrip().endswith("?all"):
        issues.append("SPF ends in ?all (neutral): gives no protection")
    policy = None
    if not dmarc:
        issues.append("no DMARC record: spoofed mail is not rejected or reported")
    else:
        tags = dict(t.strip().split("=", 1) for t in dmarc[0].split(";") if "=" in t)
        policy = tags.get("p", "").lower()
        if policy == "none":
            issues.append("DMARC policy is p=none: monitoring only, spoofed mail is still delivered")
    return {"spf": spf[0] if spf else None, "dmarc": dmarc[0] if dmarc else None,
            "dmarc_policy": policy, "issues": issues}


def org_module(domain: str) -> dict:
    from .org import org_recon

    return org_recon(domain)


MODULES = {"dns": dns_records, "rdap": rdap, "subdomains": subdomains, "headers": http_headers,
           "tls": tls_cert, "email": email_security, "org": org_module}
DEFAULT_MODULES = ["dns", "rdap", "subdomains", "headers", "tls", "email"]  # org is opt-in (long output)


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
        elif name == "tls":
            colour = "32" if data["days_left"] > 30 else "31"
            print(f"  subject: {data['subject']}   issuer: {data['issuer']}   protocol: {data['protocol']}")
            print(c(f"  expires: {data['expires']} ({data['days_left']} days left)", colour))
            print(f"  SANs: {', '.join(data['sans'])}")
        elif name == "org":
            print_org(data)
        elif name == "email":
            print(f"  SPF:   {data['spf'] or c('none', '31')}")
            print(f"  DMARC: {data['dmarc'] or c('none', '31')}")
            for issue in data["issues"]:
                print(c(f"  ! {issue}", "31"))
            if not data["issues"]:
                print(c("  no issues found", "32"))
        else:
            for k, v in data.items():
                if isinstance(v, list):
                    print(f"  {k}:")
                    for item in v:
                        print(f"    {item}")
                else:
                    print(f"  {k}: {v}")
    print()


def print_org(data: dict) -> None:
    def err(section):
        if isinstance(section, dict) and "error" in section:
            print(c(f"    error: {section['error']}", "31"))
            return True
        return False

    st = data["security_txt"]
    print("  security.txt:")
    if not err(st):
        if st:
            print(c(f"    {st['url']}", "32"))
            for contact in st["contact"]:
                print(f"    contact: {contact}")
            for policy in st["policy"]:
                print(f"    policy:  {policy}")
        else:
            print("    none published")

    rb = data["robots"]
    print("  robots.txt:")
    if not err(rb):
        if not rb["present"]:
            print("    none")
        else:
            print(f"    {rb['disallowed_total']} disallowed paths" +
                  (" (first 25 shown, all in JSON output)" if rb["disallowed_total"] > 25 else ""))
            for path in rb["disallowed"][:25]:
                print(f"    - {path}")
            for sm in rb["sitemaps"]:
                print(f"    sitemap: {sm}")

    wb = data["wayback"]
    print("  Wayback Machine:")
    if not err(wb):
        print(f"    archived {wb['first_seen']}-{wb['last_seen']} ({wb['years_archived']} years)  {wb['browse']}")

    gh = data["github"]
    print("  GitHub repos mentioning the domain:")
    if not err(gh):
        print(f"    {gh['total']} found" + (" (top 15 shown)" if gh["total"] > 15 else ""))
        for r in gh["repos"]:
            print(f"    - {r['name']:45} {r['stars']:>6} stars  {r['url']}")
        print(f"    code search: {gh['code_search']}")

    print("  Search links (open in your browser):")
    for label, link in data["search_links"].items():
        print(c(f"    {label}", "1"))
        print(f"      {link['query']}")
        print(f"      {link['google']}")


def run(domain: str, modules: list[str]) -> dict:
    def go(name):
        try:
            return name, MODULES[name](domain)
        except Exception as e:  # noqa: BLE001
            return name, {"error": str(e)}

    with ThreadPoolExecutor(max_workers=len(modules)) as pool:
        return dict(pool.map(go, modules))


def run_username(args) -> int:
    from .usernames import username_footprint

    try:
        results = username_footprint(args.username)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    payload = {"username": args.username, "results": results}
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    found = [r for r in results if r["status"] == "found"]
    print(c(f"\n== username footprint: {args.username} ==", "1;36"))
    print(f"  checked {len(results)} sites, found on {len(found)}\n")
    for r in results:
        if r["status"] == "found":
            print(c(f"  [+] {r['site']:28} {r['url']}", "32"))
        elif r["status"] == "unknown":
            print(c(f"  [?] {r['site']:28} could not check ({r['reason']})", "33"))
    print("\n  A match means the username is taken on that site, not that it is the same person.\n")
    if args.self_check:
        print_self_check(found)
    return 0


def run_nmap_import(args) -> int:
    from .nmapimport import import_nmap

    try:
        report = import_nmap(args.import_nmap, cve_lookup=not args.no_cve,
                             progress=None if args.json else lambda m: print(c(f"  {m}", "2"), file=sys.stderr))
    except (OSError, ValueError, Exception) as e:  # noqa: BLE001
        print(f"error: could not read nmap XML: {e}", file=sys.stderr)
        return 2
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    sev_colour = {"CRITICAL": "1;31", "HIGH": "31", "MEDIUM": "33", "LOW": "32"}
    print(c(f"\n== nmap import: {report['source']} ==", "1;36"))
    for host in report["hosts"]:
        name = f" ({', '.join(host['hostnames'])})" if host["hostnames"] else ""
        print(c(f"\n[{host['address']}{name}]  {len(host['ports'])} open ports", "1;33"))
        for p in host["ports"]:
            label = " ".join(x for x in (p["product"], p["version"]) if x) or "version unknown"
            print(f"  {p['port']}/{p['protocol']:<4} {p['service'] or '?':<12} {label}")
            v = p["vulns"]
            if not v:
                continue
            if "skipped" in v:
                print(c(f"      CVEs: skipped ({v['skipped']})", "2"))
            elif "error" in v:
                print(c(f"      CVEs: lookup failed ({v['error']})", "31"))
            elif not v["top"]:
                print(c("      CVEs: none known in NVD for this version", "32"))
            else:
                print(f"      {v['total']} known CVEs for {v['cpe']}" +
                      (f" (top {len(v['top'])} by severity)" if v["total"] > len(v["top"]) else ""))
                for cve in v["top"]:
                    print(c(f"      {cve['id']:<16} {cve['score']:>4} {cve['severity']:<8}", sev_colour.get(cve["severity"], "0"))
                          + f" {cve['summary']}")
    print("\n  Known CVEs match the reported version only. Distros often backport fixes without")
    print("  changing the version number, so confirm each finding before reporting it.\n")
    return 0


def print_self_check(found: list[dict] | None = None) -> None:
    from .selfcheck import GENERAL, PRIVACY, TIPS

    print(c("\n== self-check: clean up your own footprint ==", "1;36"))
    print("  These official tools only work on your own data (each one verifies it's you).\n")
    for name, url, what in GENERAL:
        print(c(f"  {name}", "1"))
        print(f"    {url}")
        print(f"    {what}")
    if found:
        print(c("\n  Privacy settings for the accounts found above (if they're yours):", "1"))
        for r in found:
            if r["site"] in PRIVACY:
                print(f"    {r['site']:28} {PRIVACY[r['site']]}")
    print(c("\n  Tips:", "1"))
    for tip in TIPS:
        print(f"    - {tip}")
    print()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="domainscope", description="Passive domain reconnaissance.")
    p.add_argument("domain", nargs="?", help="target domain, e.g. example.com")
    p.add_argument("-u", "--username", help="instead of a domain: check which sites have a profile with this username")
    p.add_argument("-m", "--modules", default=",".join(DEFAULT_MODULES),
                   help=f"comma-separated modules, or 'all' (default: {','.join(DEFAULT_MODULES)}). "
                        f"Available: {', '.join(MODULES)}")
    p.add_argument("--self-check", action="store_true",
                   help="show official tools to find and remove your own data (add -u to include "
                        "privacy links for accounts found)")
    p.add_argument("--import-nmap", metavar="FILE",
                   help="read an nmap XML scan (nmap -sV -oX FILE target) and list known CVEs per service")
    p.add_argument("--no-cve", action="store_true", help="with --import-nmap: skip the NVD CVE lookup")
    p.add_argument("-j", "--json", action="store_true", help="print JSON instead of a report")
    p.add_argument("-o", "--output", help="also save JSON results to this file")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    if args.import_nmap:
        return run_nmap_import(args)
    if args.username:
        return run_username(args)
    if args.self_check and not args.domain:
        print_self_check()
        return 0
    if not args.domain:
        p.error("give a domain, or use -u USERNAME or --self-check")

    domain = args.domain.lower().strip().removeprefix("https://").removeprefix("http://").split("/")[0]
    modules = list(MODULES) if args.modules == "all" else [m.strip() for m in args.modules.split(",") if m.strip()]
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
