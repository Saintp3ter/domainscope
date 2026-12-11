# domainscope

Passive domain reconnaissance from the command line. Give it a domain and it collects public information in seconds:

| Module | What it finds | Source |
|---|---|---|
| `dns` | A, AAAA, MX, NS, TXT, CNAME, SOA, CAA records | DNS-over-HTTPS (Cloudflare) |
| `rdap` | Registrar, creation/expiry dates, status, nameservers | RDAP (modern WHOIS) |
| `subdomains` | Subdomains seen in issued TLS certificates | Certificate Transparency (crt.sh) |
| `headers` | Server banner, present/missing HTTP security headers | The site itself |
| `tls` | Certificate subject, issuer, expiry (days left), SANs, TLS version | TLS handshake on port 443 |
| `email` | SPF and DMARC records, with spoofing risks flagged | DNS TXT records |

- **Pure Python standard library.** No dependencies required.
- **Passive.** Only public lookups and a single normal HTTPS request; no scanning or brute forcing.
- **Fast.** Modules and DNS queries run in parallel.
- **Scriptable.** Use `--json` to print JSON or `-o file.json` to save it.

## Install & run

Requires **Python 3.9+**. No packages to install.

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

## Roadmap

- [x] TLS certificate details (issuer, expiry, SANs)
- [x] Email security checks (SPF / DMARC)
- [ ] DKIM selector discovery
- [ ] Technology fingerprinting
- [ ] Resolve discovered subdomains and flag dangling CNAMEs
- [ ] Markdown/HTML report export

## License

MIT
