"""Shared pytest fixtures."""

from pathlib import Path

import pytest
from typer.testing import CliRunner


@pytest.fixture
def fixtures_dir() -> Path:
    return Path(__file__).parent / "fixtures"


@pytest.fixture
def cli_runner() -> CliRunner:
    return CliRunner()
