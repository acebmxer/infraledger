"""InfraLedger: a record of IT infrastructure and what changes in it."""

from importlib.metadata import PackageNotFoundError, version

try:
    # pyproject.toml holds the version; nothing else repeats it.
    __version__ = version("infraledger")
except PackageNotFoundError:
    __version__ = "0.0.0"
