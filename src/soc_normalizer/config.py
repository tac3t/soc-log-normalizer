"""Shared project constants and CLI enums.

Runtime configuration is deliberately minimal: this component is a deterministic
file transformer and does not read environment variables or remote configuration.
"""

from enum import IntEnum, StrEnum
from typing import Final

APP_NAME: Final = "soc-log-normalizer"

#: Version of the internal normalized-event schema. Bump when the event
#: structure changes in a way that affects consumers.
SCHEMA_VERSION: Final = "1.0"

EVENT_ID_PREFIX: Final = "evt_"
EVENT_ID_HEX_LENGTH: Final = 32

#: Default maximum content bytes for one line-oriented record. The terminator
#: (LF or CRLF) is excluded. JSON documents are whole-file and are not capped
#: by this per-line limit.
DEFAULT_MAX_RECORD_BYTES: Final = 1_048_576
MAX_RECORD_BYTES_LIMIT: Final = 1_073_741_824


class InputFormat(StrEnum):
    """Supported input container/source formats."""

    AUTO = "auto"
    JSON = "json"
    JSONL = "jsonl"
    LINUX_SSH = "linux-ssh"


class ExitCode(IntEnum):
    """Documented process exit codes.

    These are part of the CLI contract and are covered by integration tests.
    """

    SUCCESS = 0
    RECORD_ERRORS = 1
    USAGE_ERROR = 2
    FATAL_ERROR = 3
