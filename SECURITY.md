# Security policy

## Reporting a vulnerability in domainscope

If you find a security problem **in domainscope itself** (for example, a crafted nmap XML file or server response that makes it misbehave), please report it privately:

- Use GitHub's **[Report a vulnerability](https://github.com/Saintp3ter/domainscope/security/advisories/new)** button (Security tab), or
- open an issue that only says you have a security report, without details, and I'll get in touch.

Please don't post exploit details in public issues. I'll acknowledge reports within 7 days and credit you in the changelog unless you'd rather not be named.

## Supported versions

Only the latest release receives fixes.

## Responsible use

domainscope is for assessing systems **you own or are explicitly authorised to test**. Its recon modules use public sources only, and it never scans hosts itself: `--import-nmap` only reads scan files you produce. Running nmap or any scanner against systems without permission may be illegal where you live. Vulnerabilities you find in other people's systems should be reported to their owners (check their `security.txt`, which `-m org` shows).
