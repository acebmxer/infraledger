"""InfraLedger: a record of IT infrastructure and what changes in it."""

import os
from importlib.metadata import PackageNotFoundError, version

# The name that a published image was given when it was built, such as 0.2.0-beta.1. Empty in
# one that somebody built from the source.
PUBLISHED = os.environ.get("INFRALEDGER_VERSION", "").strip()

try:
    # Otherwise pyproject.toml holds the version; nothing else repeats it.
    __version__ = PUBLISHED or version("infraledger")
except PackageNotFoundError:
    __version__ = "0.0.0"
