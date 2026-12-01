import pytest

@pytest.fixture(autouse=True)
def italian_legacy_expectations(monkeypatch):
    # Historical tests assert Italian UI; new tests explicitly exercise each locale.
    monkeypatch.setenv('GB_DEFAULT_LANGUAGE','it')
