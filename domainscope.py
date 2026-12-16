#!/usr/bin/env python3
"""Run domainscope straight from a git clone, without installing it:

    ./domainscope.py example.com        (Linux/macOS)
    python domainscope.py example.com   (Windows)

To install it as a `domainscope` command instead, see the README (pipx install).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from domainscope.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
