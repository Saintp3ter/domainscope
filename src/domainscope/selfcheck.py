"""Self-exposure helper: official tools for finding and removing YOUR OWN data.

Everything here only works on the person using it (each service verifies you),
so it is a clean-up workflow, not a lookup tool.
"""

GENERAL = [
    ("Google: Results about you",
     "https://myactivity.google.com/results-about-you",
     "Finds search results showing your phone, email or address and lets you request removal."),
    ("Have I Been Pwned",
     "https://haveibeenpwned.com/",
     "Checks whether your email appeared in known data breaches; sign up for alerts."),
    ("Google: Remove outdated content",
     "https://search.google.com/search-console/remove-outdated-content",
     "Ask Google to refresh results for pages that have already been changed or deleted."),
    ("Bing: Content removal",
     "https://www.bing.com/webmaster/tools/contentremoval",
     "Same as above, for Bing."),
    ("Google Account: Security checkup",
     "https://myaccount.google.com/security-checkup",
     "Review devices, third-party access and 2-step verification."),
]

# privacy / security settings pages for sites the username check can find
PRIVACY = {
    "Instagram": "https://accountscenter.instagram.com/",
    "Threads": "https://accountscenter.instagram.com/",
    "Facebook": "https://www.facebook.com/privacy/checkup",
    "X (Twitter)": "https://x.com/settings/privacy_and_safety",
    "YouTube": "https://myaccount.google.com/privacycheckup",
    "Snapchat": "https://accounts.snapchat.com/",
    "Twitch": "https://www.twitch.tv/settings/security",
    "Telegram": "https://telegram.org/faq#privacy-settings",
    "GitHub": "https://github.com/settings/emails",
    "GitLab": "https://gitlab.com/-/profile",
    "Steam": "https://steamcommunity.com/my/edit/settings",
    "Replit": "https://replit.com/account",
    "Kaggle": "https://www.kaggle.com/settings",
    "Docker Hub": "https://app.docker.com/settings",
    "Hugging Face": "https://huggingface.co/settings/profile",
    "Mastodon (mastodon.social)": "https://mastodon.social/settings/privacy",
    "Bluesky": "https://bsky.app/settings/privacy-and-security",
    "SoundCloud": "https://soundcloud.com/settings/privacy",
    "Vimeo": "https://vimeo.com/settings/privacy",
    "Flickr": "https://www.flickr.com/account/privacy",
    "Linktree": "https://linktr.ee/admin/account",
    "Gravatar": "https://gravatar.com/profile",
}

TIPS = [
    "Use a different username for personal and professional accounts if you want them kept apart.",
    "Remove phone numbers, birthdays and home towns from public profile fields.",
    "Turn on two-factor authentication everywhere, preferably with an authenticator app.",
    "Delete accounts you no longer use: old accounts are a common source of leaked data.",
    "On GitHub, enable 'Keep my email addresses private' so commits don't expose your email.",
]
