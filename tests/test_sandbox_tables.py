import runpy
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_sandbox_decompile import ALLOW, DENY, Blob

from ipsw_parser.sandbox.tables import RELEASES, find_release

SCRIPT = Path(__file__).parent.parent / "scripts" / "update_sandbox_tables.py"


# The script is not part of the package
script: Any = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
LATEST = next(reversed(RELEASES.values()))


def test_tables_are_the_ones_which_are_generated() -> None:
    generated = script.render(dict(RELEASES), script.load_sidecar())

    assert script.TABLES.read_text(encoding="utf-8") == generated


def test_a_release_is_known_by_its_operations() -> None:
    sidecar = script.load_sidecar()

    assert set(sidecar) == set(RELEASES)
    for key, entry in sidecar.items():
        assert script.digest(entry["operations"]) == key
        assert find_release(entry["operations"]) is RELEASES[key]
        assert RELEASES[key].source == script.source_of(entry)
    assert find_release(["default"]) is None


@pytest.mark.parametrize("layout", [0, 1, 2])
def test_layout_of_a_collection_is_detected(layout: int) -> None:
    blob = Blob()
    allow, deny = blob.decision(ALLOW), blob.decision(DENY)
    profiles = [(blob.string(name), 0, 0, 0, [deny, allow, deny]) for name in ("first", "second", "third")]

    assert script.detect_layout(blob.build(profiles, layout=layout)) == layout


@pytest.mark.parametrize("collection", [b"", bytes(64), b"\x00\x80" + b"\xff" * 62])
def test_collection_of_no_known_layout(collection: bytes) -> None:
    assert script.detect_layout(collection) is None


def test_names_of_values_are_merged() -> None:
    known = [("first", 1), ("second", 2), ("two", 2), ("third", 3)]
    # 2 has one of its names only, 3 another name, 4 is new, and 1 is not named at all
    new = [("fourth", 4), ("3rd", 3), ("second", 2)]

    older = script.merge_aliases(known, [], new, False)
    assert older == ([("first", 1), ("second", 2), ("fourth", 4)], [3])
    newest = script.merge_aliases(known, [], new, True)
    assert newest == ([("fourth", 4), ("second", 2), ("first", 1)], [3])


def test_value_which_lost_its_names_gets_none_again() -> None:
    assert script.merge_aliases([("first", 1)], [3], [("third", 3), ("first", 1)], True) == ([("first", 1)], [])


def test_library_numbering_values_differently_is_reported() -> None:
    index = next(index for index, entry in enumerate(LATEST.filters) if entry and entry[0] == "system-attribute")
    name, kind, aliases = LATEST.filters[index] or ("", 0, [])
    (moved, value), (other, _) = aliases[-1], aliases[-2]
    filters = list(LATEST.filters)
    # The last value is the one of another name, as when a value is inserted before it
    filters[index] = (name, kind, [*aliases[:-2], (other, value)])
    tables = {**LATEST._asdict(), "filters": filters}
    unnamed: dict[str, dict[str, list[int]]] = {"filters": {}, "modifiers": {}}

    release, report = script.merge_release(LATEST, unnamed, tables, True)

    assert report == [f"system-attribute {value}: {moved} or {other}"]
    assert unnamed == {"filters": {"system-attribute": [value]}, "modifiers": {}}
    merged = release.filters[index]
    assert merged is not None and value not in {value for _, value in merged[2]}
    assert release.modifiers == LATEST.modifiers


def test_library_with_other_tables_cannot_share_a_release() -> None:
    tables = {**LATEST._asdict(), "fallbacks": {**LATEST.fallbacks, "file-read-data": False}}

    with pytest.raises(SystemExit, match="fallbacks of the operations"):
        script.merge_release(LATEST, {"filters": {}, "modifiers": {}}, tables, True)
