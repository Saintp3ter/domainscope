# domainscope

[![CI](https://github.com/Saintp3ter/domainscope/actions/workflows/ci.yml/badge.svg)](https://github.com/Saintp3ter/domainscope/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Platforms](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20macos-lightgrey)
[![Release](https://img.shields.io/github/v/release/Saintp3ter/domainscope)](https://github.com/Saintp3ter/domainscope/releases)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

<!-- Demo: record with `bash docs/record-demo.sh`, commit docs/demo.gif, then uncomment the next line -->
<!-- ![domainscope demo](docs/demo.gif) -->

Passive domain reconnaissance from the command line. Give it a domain and it collects public information in seconds:

| Module | What it finds | Source |
|---|---|---|
| `dns` | A, AAAA, MX, NS, TXT, CNAME, SOA, CAA records | DNS-over-HTTPS (Cloudflare) |
| `rdap` | Registrar, creation/expiry dates, status, nameservers | RDAP (modern WHOIS) |
| `subdomains` | Subdomains seen in issued TLS certificates | Certificate Transparency (crt.sh) |
| `headers` | Server banner, present/missing HTTP security headers | The site itself |
| `tls` | Certificate subject, issuer, expiry (days left), SANs, TLS version | TLS handshake on port 443 |
| `email` | SPF and DMARC records, with spoofing risks flagged | DNS TXT records |
| `org` *(opt-in)* | security.txt, robots.txt hidden paths, archive history, GitHub repos mentioning the domain, ready-made search dorks | Public files, Wayback Machine, GitHub API |

The first six run by default. Add `org` with `-m org`, or run everything with `-m all`.

- **Pure Python standard library.** No dependencies required.
- **Passive.** Only public lookups and a single normal HTTPS request; no scanning or brute forcing.
- **Fast.** Modules and DNS queries run in parallel.
- **Scriptable.** Use `--json` to print JSON or `-o file.json` to save it.

## Install & run

Requires **Python 3.9+**. No other packages needed.

### Option 1: install as a command (recommended)

With [pipx](https://pipx.pypa.io/) (`sudo apt install pipx` on Kali/Debian, `pip install pipx` elsewhere):

```bash
pipx install git+https://github.com/Saintp3ter/domainscope.git
domainscope example.com
domainscope -u yourname
```

Update later with `pipx upgrade domainscope`. You can also use `python -m domainscope ...` after a plain `pip install`.

### Option 2: run straight from a clone

No install step: clone the repo and run the script, as below.

### Windows (Command Prompt or PowerShell)

1. Install Python from [python.org](https://www.python.org/downloads/) and tick **"Add python.exe to PATH"** during setup.
2. Get the code, either with git or by downloading the ZIP (green **Code** button → **Download ZIP**, then extract it).

```cmd
git clone https://github.com/Saintp3ter/domainscope.git
cd domainscope
python domainscope.py example.com
python domainscope.py -u yourname
```

If `python` isn't recognised, try `py domainscope.py example.com`.

### Linux / macOS (Terminal)

```bash
sudo apt install python3 git        # Debian/Ubuntu/Kali, if not already installed
git clone https://github.com/Saintp3ter/domainscope.git
cd domainscope
python3 domainscope.py example.com
python3 domainscope.py -u yourname
```

Optionally make it executable: `chmod +x domainscope.py` then `./domainscope.py example.com`.

### Troubleshooting

Requires Python 3.9+ (`python --version` / `python3 --version`). If you get `CERTIFICATE_VERIFY_FAILED` errors (common on Windows), install the optional `truststore` package so Python uses your OS certificate store:

```bash
pip install truststore
```

## Usage

```
domainscope [-h] [-m MODULES] [-j] [-o OUTPUT] [-V] domain
```

```bash
python domainscope.py example.com                      # full report
python domainscope.py example.com -m dns,headers       # only some modules
python domainscope.py example.com -j                   # JSON to stdout
python domainscope.py example.com -o results.json      # save JSON
```

### Organisation recon

```bash
python domainscope.py example.com -m org
```

Maps an organisation's public attack surface the way a pentest or bug-bounty recon phase does:

- **security.txt**: where to report vulnerabilities (contact, bounty policy)
- **robots.txt**: paths the site hides from crawlers, which often reveal admin or staging areas
- **Wayback Machine**: how many years of the site are archived, with a link to browse old versions
- **GitHub**: public repositories mentioning the domain (leaked configs and internal tools turn up here), plus a code-search link
- **Search dorks**: ready-made Google/DuckDuckGo links for exposed documents, config/backup files, login pages, directory listings, paste-site mentions, job postings (which reveal the tech stack) and public Trello/Notion/Docs pages

domainscope builds the search links but never scrapes search engines itself: that would break their terms of service and get blocked. You open the links in your browser.

### nmap import + CVE lookup

domainscope doesn't scan. Run nmap yourself, **only against systems you own or have written permission to test**, then let domainscope turn the results into a vulnerability summary:

```bash
nmap -sV -oX scan.xml target.example.com     # -sV (version detection) is required for CVE matching
python3 domainscope.py --import-nmap scan.xml
python3 domainscope.py --import-nmap scan.xml -o findings.json   # save results as JSON
python3 domainscope.py --import-nmap scan.xml --no-cve           # just list ports/services, offline
```

```
[192.0.2.10 (test.example)]  3 open ports
  80/tcp  http         Apache httpd 2.4.49
      88 known CVEs for cpe:2.3:a:apache:http_server:2.4.49 (top 10 by severity)
      CVE-2021-41773    9.8 CRITICAL A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49...
      CVE-2021-42013    9.8 CRITICAL It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient...
```

- CVE data comes from the **NIST National Vulnerability Database (NVD)**.
- Each CVE is checked against its **actual affected version ranges**, so you only see CVEs that cover the exact version nmap detected.
- NVD allows about 5 requests per 30 seconds without a key, so lookups are paced automatically. A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) speeds this up: `export NVD_API_KEY=your-key` (Linux) or `set NVD_API_KEY=your-key` (Windows).
- **Confirm before reporting.** Matches are based on the version number only. Linux distributions often backport security fixes without changing it, so a match is a lead to verify, not proof the host is vulnerable.

### Self-check: clean up your own footprint

```bash
python domainscope.py --self-check                  # official removal & breach tools
python domainscope.py -u yourname --self-check      # + privacy settings for each account found
```

Lists the official tools that only work on **your own** data, such as Google's *Results about you* (find and remove your phone, email and address from search) and Have I Been Pwned. It adds direct links to the privacy settings of every account the username scan finds, plus hardening tips.

### Username footprint

Check which of 33 sites have a profile with a given username, including **Instagram, X (Twitter), Facebook, YouTube, Threads, Snapchat, Twitch**, Telegram, Steam, GitHub, GitLab, Docker Hub, Hugging Face, Kaggle, Mastodon, Bluesky, Hacker News, Wikipedia and more:

```bash
python domainscope.py -u yourname
python domainscope.py -u yourname -j      # JSON
```

```
== username footprint: Saintp3ter ==
  checked 33 sites, found on 4

  [+] Facebook                     https://www.facebook.com/Saintp3ter
  [+] GitHub                       https://github.com/Saintp3ter
  [+] Replit                       https://replit.com/@Saintp3ter
  [+] X (Twitter)                  https://x.com/Saintp3ter
```

Useful for auditing your own online footprint, protecting a brand handle, or picking a username that's free everywhere. It only reports whether a profile **exists** and links to it: it does not scrape profile content or collect personal data. A match means the name is taken on that site, not that it belongs to the same person. Sites that block automated checks are reported as "could not check" rather than guessed. Each site's check was verified against a known existing account and a random non-existent one.

Not supported: TikTok and Pinterest (they return the same page whether or not a user exists) and LinkedIn and Reddit (they block automated requests). domainscope uses plain public requests only and does not try to get around bot protection, so these are left out rather than guessed. Big platforms may also rate-limit you after many checks; those results show as "could not check".

### Example output

```
== domainscope report: example.com ==

[dns]
  A:
    104.20.23.154
  NS:
    hera.ns.cloudflare.com.
  TXT:
    "v=spf1 -all"

[rdap]
  registrar: RESERVED-Internet Assigned Numbers Authority
  created: 1995-08-14T04:00:00Z
  expires: 2027-08-13T04:00:00Z

[subdomains]
  5 found
  - dev.example.com
  - www.example.com

[headers]
  status: 200   server: cloudflare
  - strict-transport-security (missing)
  - content-security-policy (missing)

[tls]
  subject: example.com   issuer: SSL Corporation   protocol: TLSv1.3
  expires: Feb 22 23:53:08 2027 GMT (73 days left)
  SANs: *.example.com, example.com

[email]
  SPF:   v=spf1 -all
  DMARC: v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
  no issues found
```

## Notes

- crt.sh is a free public service and is sometimes slow or overloaded; domainscope retries automatically. Very large domains may still time out.
- Only use this tool on domains you own or are authorised to assess.

## Tests

```bash
python -m unittest discover -s tests     # fast offline tests
python tests/check_sites.py              # live: verifies every username-site rule still works
```

GitHub Actions runs the tests on Linux, Windows and macOS (Python 3.10 and 3.13, plus 3.9 on Windows) on every push. Every Monday it also re-checks all username-site rules, so a site that changes its pages gets flagged.

## Roadmap

- [x] TLS certificate details (issuer, expiry, SANs)
- [x] Email security checks (SPF / DMARC)
- [ ] DKIM selector discovery
- [x] Organisation recon (security.txt, robots.txt, Wayback, GitHub, search dorks)
- [x] Self-check / footprint clean-up helper
- [x] CI on Linux, Windows and macOS
- [x] nmap XML import with NVD CVE lookup
- [ ] Technology fingerprinting
- [ ] Resolve discovered subdomains and flag dangling CNAMEs
- [ ] Markdown/HTML report export

## Contributing & security

See [CONTRIBUTING.md](CONTRIBUTING.md) to add a site or feature, [SECURITY.md](SECURITY.md) to report a vulnerability in domainscope, and [CHANGELOG.md](CHANGELOG.md) for release history.

## License

MIT
