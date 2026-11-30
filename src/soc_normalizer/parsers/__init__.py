"""Input parsers and format detection.

Parsing is intentionally separate from validation, normalization, and export.
Parsers answer "what JSON values are in this file and where?"; they do not
interpret security semantics.
"""

from soc_normalizer.parsers.detection import detect_input_format
from soc_normalizer.parsers.json_parser import parse_json_file
from soc_normalizer.parsers.jsonl_parser import parse_jsonl_file
from soc_normalizer.parsers.linux_ssh_parser import (
    LinuxSSHParseResult,
    LinuxSSHRecord,
    parse_linux_ssh_file,
)
from soc_normalizer.parsers.types import InputFileError, ParsedRecord, ParseResult

__all__ = [
    "InputFileError",
    "LinuxSSHParseResult",
    "LinuxSSHRecord",
    "ParseResult",
    "ParsedRecord",
    "detect_input_format",
    "parse_json_file",
    "parse_jsonl_file",
    "parse_linux_ssh_file",
]
