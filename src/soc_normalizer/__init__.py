"""SOC log normalizer: deterministic, offline normalization of security events."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("soc-log-normalizer")
except PackageNotFoundError:  # Running from a source tree without installation.
    __version__ = "0.1.0"

__all__ = ["__version__"]
