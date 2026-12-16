# Changelog

All notable changes to domainscope. Format based on [Keep a Changelog](https://keepachangelog.com/); versions follow [Semantic Versioning](https://semver.org/).

## [0.6.0] - 2026-12-16
### Added
- Installable package: `pipx install git+https://github.com/Saintp3ter/domainscope.git` gives a `domainscope` command; `python -m domainscope` also works.
- `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`.
- Demo recording script (`docs/record-demo.sh`).
### Changed
- Code moved into a `src/domainscope/` package. `./domainscope.py` still runs straight from a clone.

## [0.5.0] - 2026-12-12
### Added
- `--import-nmap FILE`: read an nmap `-sV -oX` scan and list known CVEs per service from the NIST NVD, filtered by each CVE's real affected-version ranges.
- `--no-cve` for an offline port/service list; `NVD_API_KEY` support.
- `.gitattributes` so files keep Unix line endings on every OS.

## [0.4.0] - 2026-12-11
### Added
- `-m org` organisation recon: security.txt, robots.txt, Wayback Machine history, GitHub repos mentioning the domain, ready-made search dorks.
- `--self-check`: official tools for finding and removing your own data, plus privacy links for accounts found by `-u`.
- Offline unit tests, live site-rule checker and GitHub Actions CI on Linux, Windows and macOS (weekly site-rule check).

## [0.3.0] - 2026-12-11
### Added
- `-u USERNAME` footprint check across 33 sites, including Instagram, X, Facebook, YouTube, Threads, Snapchat and Twitch. Each rule verified against a real and a non-existent account.

## [0.2.0] - 2026-12-11
### Added
- `tls` module: certificate issuer, expiry, SANs and TLS version.
- `email` module: SPF and DMARC checks with spoofing risks flagged.

## [0.1.0] - 2026-12-11
### Added
- First release: `dns`, `rdap`, `subdomains` (certificate transparency) and `headers` modules; JSON output.

[0.6.0]: https://github.com/Saintp3ter/domainscope/releases/tag/v0.6.0
