import sys

from usb_unshortcut import update, winutil


def test_version_compare():
    assert update.is_newer("0.3.0", "0.2.0")
    assert update.is_newer("v1.0", "0.9.9")
    assert not update.is_newer("0.2.0", "0.2.0")
    assert not update.is_newer("0.1.9", "0.2.0")
    assert update.parse_version("v0.10.1") == (0, 10, 1)


def test_check_handles_network_failure(monkeypatch):
    monkeypatch.setattr(update, "fetch_latest", lambda timeout=5: None)
    assert update.check() is None
    monkeypatch.setattr(update, "fetch_latest", lambda timeout=5: update.ReleaseInfo("99.0.0", "u"))
    assert update.check().version == "99.0.0"
    monkeypatch.setattr(update, "fetch_latest", lambda timeout=5: update.ReleaseInfo("0.0.1", "u"))
    assert update.check() is None


def test_drive_root():
    assert winutil.drive_root(r"G:\a\b") == "G:\\"
    assert winutil.drive_root("G:") == "G:\\"
    assert winutil.is_drive_root("G:\\") and not winutil.is_drive_root(r"G:\a")
    if sys.platform != "win32":
        assert winutil.drive_root("/tmp/x") == ""
        assert not winutil.eject("/tmp")
        assert not winutil.is_removable("/tmp")
