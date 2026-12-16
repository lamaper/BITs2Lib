"""共享 fixtures。"""

from pathlib import Path

import pytest

from bits2lib.catalog import Catalog

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def catalog() -> Catalog:
    return Catalog(REPO_ROOT)
