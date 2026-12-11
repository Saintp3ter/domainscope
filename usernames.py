"""Username footprint check: does a profile with this username exist on each site?

Reports existence and the profile link only. It does not scrape profile contents,
collect personal data or try to link accounts to one person.

Each site has a detection rule:
  status          found on HTTP 200, not found on 404/410 (status+400: 400 also = not found)
  absent:<text>   found on 200 unless <text> is in the body
  present:<text>  found on 200 only if <text> is in the body
  title_has:<t>   found if the page <title> contains <t>
  title_not:<t>   found if the page <title> is anything other than the generic <t>
Anything else (403, 429, timeouts, bot walls) is reported as "unknown", never guessed.
"""
from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

UA = "Mozilla/5.0 (compatible; domainscope-username/0.3)"
TIMEOUT = 15

# name: (profile url shown to user, check url, rule)
SITES = {
    "Instagram": ("https://www.instagram.com/{}/", "https://www.instagram.com/{}/", "title_has:&#064;"),
    "Threads": ("https://www.threads.net/@{}", "https://www.threads.net/@{}", "title_has:&#064;"),
    "X (Twitter)": ("https://x.com/{}", "https://x.com/{}", "status"),
    "YouTube": ("https://www.youtube.com/@{}", "https://www.youtube.com/@{}", "status"),
    "Snapchat": ("https://www.snapchat.com/add/{}", "https://www.snapchat.com/add/{}", "status"),
    "Facebook": ("https://www.facebook.com/{}", "https://www.facebook.com/{}", "title_not:Facebook"),
    "Twitch": ("https://www.twitch.tv/{}", "https://www.twitch.tv/{}", "title_not:Twitch"),
    "GitHub": ("https://github.com/{}", "https://api.github.com/users/{}", "status"),
    "GitLab": ("https://gitlab.com/{}", "https://gitlab.com/api/v4/users?username={}", "present:\"username\""),
    "Codeberg": ("https://codeberg.org/{}", "https://codeberg.org/api/v1/users/{}", "status"),
    "Docker Hub": ("https://hub.docker.com/u/{}", "https://hub.docker.com/v2/users/{}/", "status"),
    "Hacker News": ("https://news.ycombinator.com/user?id={}",
                    "https://hacker-news.firebaseio.com/v0/user/{}.json", "absent:null"),
    "Dev.to": ("https://dev.to/{}", "https://dev.to/api/users/by_username?url={}", "status"),
    "Keybase": ("https://keybase.io/{}", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={}",
                "absent:\"them\":[null]"),
    "Hugging Face": ("https://huggingface.co/{}", "https://huggingface.co/api/users/{}/overview", "status"),
    "Kaggle": ("https://www.kaggle.com/{}", "https://www.kaggle.com/{}", "status"),
    "Replit": ("https://replit.com/@{}", "https://replit.com/@{}", "status"),
    "Codewars": ("https://www.codewars.com/users/{}", "https://www.codewars.com/api/v1/users/{}", "status"),
    "Chess.com": ("https://www.chess.com/member/{}", "https://api.chess.com/pub/player/{}", "status"),
    "Lichess": ("https://lichess.org/@/{}", "https://lichess.org/api/user/{}", "status"),
    "Mastodon (mastodon.social)": ("https://mastodon.social/@{}",
                                   "https://mastodon.social/api/v1/accounts/lookup?acct={}", "status"),
    "Bluesky": ("https://bsky.app/profile/{}.bsky.social",
                "https://bsky.social/xrpc/com.atproto.identity.resolveHandle?handle={}.bsky.social", "status+400"),
    "Telegram": ("https://t.me/{}", "https://t.me/{}", "present:tgme_page_title"),
    "Steam": ("https://steamcommunity.com/id/{}", "https://steamcommunity.com/id/{}",
              "absent:The specified profile could not be found"),
    "SoundCloud": ("https://soundcloud.com/{}", "https://soundcloud.com/{}", "status"),
    "Vimeo": ("https://vimeo.com/{}", "https://vimeo.com/{}", "status"),
    "Flickr": ("https://www.flickr.com/people/{}", "https://www.flickr.com/people/{}", "status"),
    "Dribbble": ("https://dribbble.com/{}", "https://dribbble.com/{}", "status"),
    "Linktree": ("https://linktr.ee/{}", "https://linktr.ee/{}", "status"),
    "About.me": ("https://about.me/{}", "https://about.me/{}", "status"),
    "itch.io": ("https://{}.itch.io", "https://{}.itch.io", "status"),
    "Wikipedia": ("https://en.wikipedia.org/wiki/User:{}",
                  "https://en.wikipedia.org/w/api.php?action=query&list=users&format=json&ususers={}",
                  "absent:\"missing\""),
    "Gravatar": ("https://gravatar.com/{}", "https://en.gravatar.com/{}.json", "status"),
}

VALID = re.compile(r"[A-Za-z0-9._-]{1,39}")


def check_site(name: str, username: str) -> dict:
    profile, url, rule = SITES[name]
    u = urllib.parse.quote(username)
    result = {"site": name, "url": profile.format(u)}
    req = urllib.request.Request(url.format(u), headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            status, body = resp.status, resp.read(500_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, body = e.code, ""
    except Exception as e:  # noqa: BLE001
        return {**result, "status": "unknown", "reason": type(e).__name__}

    if status in (404, 410) or (status == 400 and rule == "status+400"):
        return {**result, "status": "not found"}
    if status != 200:
        return {**result, "status": "unknown", "reason": f"HTTP {status}"}
    if rule.startswith("status"):
        found = True
    elif rule.startswith("absent:"):
        needle = rule[7:]
        if needle == "null":  # JSON APIs that answer a literal null for unknown users
            found = body.strip() != "null"
        else:  # compare against raw and whitespace-free body (compact vs pretty JSON)
            found = needle not in body and needle not in re.sub(r"\s", "", body)
    elif rule.startswith("title_"):
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S)
        title = m.group(1).strip() if m else ""
        if not title:  # bot wall or JS-only page: no signal either way
            return {**result, "status": "unknown", "reason": "no page title"}
        kind, text = rule.split(":", 1)
        found = text in title if kind == "title_has" else title != text
    else:
        found = rule[8:] in body
    return {**result, "status": "found" if found else "not found"}


def username_footprint(username: str) -> list[dict]:
    if not VALID.fullmatch(username):
        raise ValueError("usernames may only contain letters, digits, '.', '_' and '-' (max 39)")
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda s: check_site(s, username), SITES))
    order = {"found": 0, "unknown": 1, "not found": 2}
    return sorted(results, key=lambda r: (order[r["status"]], r["site"].lower()))
