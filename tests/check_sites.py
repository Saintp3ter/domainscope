"""Live check that every username-site rule still works (needs network).

For each site: a known existing account must be "found" and a random name must be
"not found". Sites that rate-limit ("unknown") are reported but don't fail the run.
Exit code 1 if any rule gives a wrong answer, so CI flags sites that changed.

Run: python tests/check_sites.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
try:
    import truststore
    truststore.inject_into_ssl()
except ImportError:
    pass

from domainscope.usernames import SITES, check_site  # noqa: E402

KNOWN = {
    "Instagram": "nasa", "Threads": "nasa", "X (Twitter)": "nasa", "YouTube": "nasa",
    "Snapchat": "nasa", "Facebook": "nasa", "Twitch": "nasa",
    "GitHub": "torvalds", "GitLab": "sytses", "Codeberg": "Codeberg", "Docker Hub": "torvalds",
    "Hacker News": "pg", "Dev.to": "ben", "Keybase": "torvalds", "Hugging Face": "torvalds",
    "Kaggle": "torvalds", "Replit": "torvalds", "Codewars": "torvalds", "Chess.com": "torvalds",
    "Lichess": "torvalds", "Mastodon (mastodon.social)": "torvalds", "Bluesky": "jay",
    "Telegram": "torvalds", "Steam": "torvalds", "SoundCloud": "torvalds", "Vimeo": "staff",
    "Flickr": "flickr", "Dribbble": "dribbble", "Linktree": "linktree", "About.me": "tony",
    "itch.io": "leafo", "Wikipedia": "torvalds", "Gravatar": "beau",
}
FAKE = "zq9xv7kp2mw4trjl"


def main() -> int:
    missing = set(SITES) - set(KNOWN)
    if missing:
        print(f"no known account listed for: {', '.join(sorted(missing))}")
        return 1
    broken, skipped = [], []
    for site in SITES:
        real, fake = check_site(site, KNOWN[site]), check_site(site, FAKE)
        if "unknown" in (real["status"], fake["status"]):
            skipped.append(site)
            mark = "SKIP"
        elif real["status"] == "found" and fake["status"] == "not found":
            mark = "ok"
        else:
            broken.append(site)
            mark = "BROKEN"
        print(f"{mark:6} {site:28} real={real['status']:9} fake={fake['status']}")
    print(f"\n{len(SITES) - len(broken) - len(skipped)} ok, {len(skipped)} skipped (rate-limited), "
          f"{len(broken)} broken")
    if broken:
        print("broken:", ", ".join(broken))
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
