# domainscope

Passive domain reconnaissance from the command line. Give it a domain and it collects public information in seconds:

| Module | What it finds | Source |
|---|---|---|
| `dns` | A, AAAA, MX, NS, TXT, CNAME, SOA, CAA records | DNS-over-HTTPS (Cloudflare) |
| `rdap` | Registrar, creation/expiry dates, status, nameservers | RDAP (modern WHOIS) |
| `subdomains` | Subdomains seen in issued TLS certificates | Certificate Transparency (crt.sh) |
| `headers` | Server banner, present/missing HTTP security headers | The site itself |

- **Pure Python standard library.** No dependencies required.
- **Passive.** Only public lookups and a single normal HTTPS request; no scanning or brute forcing.
- **Fast.** Modules and DNS queries run in parallel.
- **Scriptable.** Use `--json` to print JSON or `-o file.json` to save it.

## Install

```bash
git clone https://github.com/Saintp3ter/domainscope.git
cd domainscope
python domainscope.py example.com
```

Requires Python 3.9+. If you get `CERTIFICATE_VERIFY_FAILED` errors (common on Windows), install the optional `truststore` package so Python uses your OS certificate store:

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
```

## Notes

- crt.sh is a free public service and is sometimes slow or overloaded; domainscope retries automatically. Very large domains may still time out.
- Only use this tool on domains you own or are authorised to assess.

## Roadmap

- [ ] TLS certificate details (issuer, expiry, SANs)
- [ ] Email security checks (SPF / DMARC / DKIM analysis)
- [ ] Technology fingerprinting
- [ ] Resolve discovered subdomains and flag dangling CNAMEs
- [ ] Markdown/HTML report export

## License

MIT
