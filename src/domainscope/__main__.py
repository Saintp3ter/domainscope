"""Allows `python -m domainscope ...`."""
import sys

from .cli import main

sys.exit(main())
