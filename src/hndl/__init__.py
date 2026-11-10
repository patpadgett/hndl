"""hndl - a live process file system and I/O inspector."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("hndl")
except PackageNotFoundError:  # pragma: no cover - running from a source tree
    __version__ = "0.0.0"