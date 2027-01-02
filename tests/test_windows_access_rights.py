import pytest

from app.adapters.windows import WindowsSecurityAdapter


@pytest.mark.parametrize(
    "mask,expected",
    [
        ("0x2", ["WRITE_DATA"]),
        ("0x4", ["APPEND_DATA"]),
        ("0x6", ["WRITE_DATA", "APPEND_DATA"]),
        ("0x10", ["WRITE_EXTENDED_ATTRIBUTES"]),
        ("0x100", ["WRITE_ATTRIBUTES"]),
        ("0x10000", ["DELETE_ACCESS"]),
        ("0x40000", ["WRITE_DAC"]),
        ("0x80000", ["WRITE_OWNER"]),
        ("0x110", [
            "WRITE_EXTENDED_ATTRIBUTES",
            "WRITE_ATTRIBUTES",
        ]),
        ("0x1", []),
        ("0x0", []),
        ("invalid", []),
        (None, []),
        ("-1", []),
        ("0x100000000", []),
    ],
)
def test_windows_access_classification(mask, expected):
    assert (
        WindowsSecurityAdapter.classify_access_rights(mask)
        == expected
    )
