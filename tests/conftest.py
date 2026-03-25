"""pytest configuration."""
import pytest


# All async tests run with anyio
pytest_plugins = ("anyio",)
