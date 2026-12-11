"""Organisation recon for a domain: passive, public sources only.

  * security.txt       how the organisation wants vulnerabilities reported
  * robots.txt         paths the site asks crawlers to skip (often admin/staging areas)
  * Wayback Machine    how much of the site's history is archived
  * GitHub             public repositories that mention the domain
  * Search links       ready-made search-engine queries (dorks) for you to open in a browser

domainscope never scrapes search engines itself (that breaks their terms of service and
gets blocked); it builds the query links and leaves the searching to you.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

UA = "domainscope-org/0.4"
TIMEOUT = 20


def _get(url: str, accept: str = "*/*"):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read(300_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""


def security_txt(domain: str) -> dict | None:
    for path in ("/.well-known/security.txt", "/security.txt"):
        status, body = _get(f"https://{domain}{path}", "text/plain")
        if status == 200 and "contact:" in body.lower():
            fields = {}
            for line in body.splitlines():
                if ":" in line and not line.startswith("#"):
                    k, v = line.split(":", 1)
                    fields.setdefault(k.strip().lower(), []).append(v.strip())
            return {"url": f"https://{domain}{path}", "contact": fields.get("contact", []),
                    "policy": fields.get("policy", []), "expires": (fields.get("expires") or [None])[0]}
    return None


def robots_txt(domain: str) -> dict:
    status, body = _get(f"https://{domain}/robots.txt", "text/plain")
    if status != 200:
        return {"present": False}
    disallow, sitemaps = set(), []
    for line in body.splitlines():
        line = line.split("#", 1)[0].strip()
        low = line.lower()
        if low.startswith("disallow:") and line[9:].strip() not in ("", "/"):
            disallow.add(line[9:].strip())
        elif low.startswith("sitemap:"):
            sitemaps.append(line[8:].strip())
    return {"present": True, "disallowed": sorted(disallow), "disallowed_total": len(disallow),
            "sitemaps": sitemaps}


def wayback(domain: str) -> dict:
    q = urllib.parse.urlencode({"url": domain, "output": "json", "fl": "timestamp",
                                "collapse": "timestamp:4", "limit": "500"})
    status, body = _get(f"https://web.archive.org/cdx/search/cdx?{q}", "application/json")
    if status != 200 or not body.strip():
        return {"error": f"HTTP {status}"}
    rows = json.loads(body)[1:]
    years = sorted({r[0][:4] for r in rows})
    return {"first_seen": years[0] if years else None, "last_seen": years[-1] if years else None,
            "years_archived": len(years),
            "browse": f"https://web.archive.org/web/*/{domain}/*"}


def github_repos(domain: str) -> dict:
    q = urllib.parse.urlencode({"q": f'"{domain}"', "sort": "stars", "per_page": "15"})
    status, body = _get(f"https://api.github.com/search/repositories?{q}", "application/vnd.github+json")
    if status != 200:
        return {"error": f"HTTP {status} (GitHub limits unauthenticated searches; try again in a minute)"}
    data = json.loads(body)
    return {"total": data.get("total_count", 0),
            "repos": [{"name": r["full_name"], "url": r["html_url"], "stars": r["stargazers_count"]}
                      for r in data.get("items", [])],
            "code_search": f"https://github.com/search?type=code&q={urllib.parse.quote(chr(34) + domain + chr(34))}"}


DORKS = {
    "Exposed documents": "site:{d} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)",
    "Config / backup / log files": "site:{d} (ext:env OR ext:bak OR ext:sql OR ext:log OR ext:conf OR ext:ini)",
    "Login and admin pages": "site:{d} (inurl:login OR inurl:admin OR inurl:signin OR intitle:dashboard)",
    "Subdomains in search": "site:*.{d} -site:www.{d}",
    "Directory listings": "site:{d} intitle:\"index of\"",
    "Pastebin mentions": "site:pastebin.com \"{d}\"",
    "Job postings (tech stack)": "\"{d}\" (site:linkedin.com/jobs OR site:greenhouse.io OR site:lever.co)",
    "Public Trello / Notion / Docs": "\"{d}\" (site:trello.com OR site:notion.site OR site:docs.google.com)",
}


def search_links(domain: str) -> dict:
    out = {}
    for label, dork in DORKS.items():
        q = urllib.parse.quote_plus(dork.format(d=domain))
        out[label] = {"query": dork.format(d=domain),
                      "google": f"https://www.google.com/search?q={q}",
                      "duckduckgo": f"https://duckduckgo.com/?q={q}"}
    return out


def org_recon(domain: str) -> dict:
    result = {}
    for name, fn in (("security_txt", security_txt), ("robots", robots_txt), ("wayback", wayback),
                     ("github", github_repos)):
        try:
            result[name] = fn(domain)
        except Exception as e:  # noqa: BLE001
            result[name] = {"error": str(e)}
    result["search_links"] = search_links(domain)
    return result
