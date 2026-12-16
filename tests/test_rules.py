from bits2lib.rules import version_in_range


def test_exact():
    assert version_in_range("19.0.0", "19.0.0")
    assert not version_in_range("19.0.1", "19.0.0")
    assert version_in_range("19.0", "19.0.0")  # 补零比较


def test_or_and_range():
    spec = ">=15.0.0 <15.0.5 || >=15.1.0 <15.1.9"
    assert version_in_range("15.0.4", spec)
    assert not version_in_range("15.0.5", spec)
    assert version_in_range("15.1.0", spec)
    assert version_in_range("15.1.8", spec)
    assert not version_in_range("15.1.9", spec)
    assert not version_in_range("15.2.0", spec)


def test_hyphen_and_wildcards():
    assert version_in_range("19.1.1", "19.0.0 - 19.2.0")
    assert not version_in_range("19.2.1", "19.0.0 - 19.2.0")
    assert version_in_range("15.3.2", "15.x")
    assert not version_in_range("16.0.0", "15.x")
    assert version_in_range("1.2.3", "*")


def test_caret_and_tilde():
    assert version_in_range("1.9.0", "^1.2.3")
    assert not version_in_range("2.0.0", "^1.2.3")
    assert version_in_range("0.2.5", "^0.2.3")
    assert not version_in_range("0.3.0", "^0.2.3")
    assert version_in_range("1.2.9", "~1.2.3")
    assert not version_in_range("1.3.0", "~1.2.3")


def test_loose_inputs():
    assert version_in_range("v15.2.0", ">=15.0.0")
    assert version_in_range("15.2.6", ">=15.2.0 <15.2.6 || >=15.3.0 <15.3.6") is False
