import logging
from pathlib import Path

import pytest

from ipsw_parser import build_identity


def test_entries_which_are_not_copied_are_named(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    src, output = tmp_path / "src", tmp_path / "output"
    (src / "usr/lib").mkdir(parents=True)
    (src / "usr/lib/libfoo.dylib").write_bytes(b"foo")
    (src / "usr/lib/libbar.dylib").symlink_to("libfoo.dylib")

    with caplog.at_level(logging.WARNING):
        build_identity._copy_tree(src, output)
        assert not caplog.records
        # Extracting over a previous extraction: the symlink is already there
        build_identity._copy_tree(src, output)

    assert (output / "usr/lib/libfoo.dylib").read_bytes() == b"foo"
    # The wording of the reason is up to the OS
    (message,) = caplog.messages
    assert message.startswith(f"1 entries were not copied into {output}:\n  {Path('usr/lib/libbar.dylib')}: [")
