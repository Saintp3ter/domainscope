# Contributing

Thanks for helping. Bug reports, site-rule fixes and small features are all welcome.

## Ground rules

- **Standard library only.** domainscope must keep working with a plain Python 3.9+ install. Optional extras (like `truststore`) must stay optional.
- **Passive by design.** No port scanning, brute forcing, search-engine scraping, bot-protection bypasses, or collecting personal data about people. Username checks report existence only.
- **Report uncertainty, don't guess.** If a source can't be checked, say "unknown" rather than inventing a result.

## Development setup

```bash
git clone https://github.com/Saintp3ter/domainscope.git
cd domainscope
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e .
python -m unittest discover -s tests              # offline tests, must pass
```

## Adding or fixing a username site

1. Add the site to `SITES` in `src/domainscope/usernames.py` with a detection rule (see the module docstring).
2. Add a known existing account for it to `KNOWN` in `tests/check_sites.py`.
3. Run `python tests/check_sites.py`. The site must show `ok` (found for the real account, not found for a random one).

## Pull requests

- Keep each PR focused on one change, with tests for new logic.
- Update `README.md` and `CHANGELOG.md` (under an "Unreleased" heading) when behaviour changes.
- CI must pass on Linux, Windows and macOS.
