import base64
import errno
import json
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

import pytest
from Crypto.Protocol import HPKE
from Crypto.PublicKey import ECC

from ipsw_parser import build_identity
from ipsw_parser.process import ProcessExecutionError

KEY_URL = "https://wkms-public.apple.com/fcs-keys/SomeKey="
SYMMETRIC_KEY = bytes(range(32))


def _entry(key: str, value: bytes) -> bytes:
    data = key.encode() + b"\0" + value
    return struct.pack("<I", len(data) + 4) + data


def _aea(path: Path, private_key: ECC.EccKey) -> Path:
    """Write the header of an AEA whose symmetric key is wrapped for ``private_key``."""
    cipher = HPKE.new(receiver_key=private_key.public_key(), aead_id=HPKE.AEAD.AES256_GCM)
    response = {
        "enc-request": base64.b64encode(cipher.enc).decode(),
        "wrapped-key": base64.b64encode(cipher.seal(SYMMETRIC_KEY)).decode(),
    }
    auth_data = _entry("com.apple.wkms.fcs-response", json.dumps(response).encode())
    auth_data += _entry("com.apple.wkms.fcs-key-url", KEY_URL.encode())
    path.write_bytes(b"AEA1" + struct.pack("<II", 1, len(auth_data)) + auth_data + b"encrypted")
    return path


class _Response:
    def __init__(self, text: str) -> None:
        self.text = text

    def raise_for_status(self) -> None:
        pass

    def json(self) -> object:
        return json.loads(self.text)


def _pem_db(private_key: ECC.EccKey, name: str) -> str:
    return json.dumps({name: base64.b64encode(private_key.export_key(format="PEM").encode()).decode()})


def test_key_is_unwrapped_with_the_private_key_of_the_pem_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    private_key = ECC.generate(curve="P-256")
    pem_db = tmp_path / "pem-db.json"
    # The names of a PEM DB are matched whatever their case
    pem_db.write_text(_pem_db(private_key, "somekey="))
    monkeypatch.delattr(build_identity.requests, "get")

    key = build_identity._aea_key(_aea(tmp_path / "image.dmg.aea", private_key), str(pem_db))

    assert base64.b64decode(key) == SYMMETRIC_KEY


@pytest.mark.parametrize("pem_db", [None, "https://example.com/pem-db.json"])
def test_private_key_is_fetched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pem_db: Optional[str]) -> None:
    private_key = ECC.generate(curve="P-256")
    # A PEM DB lacking the key leaves it to the URL of the header
    responses = {
        KEY_URL: private_key.export_key(format="PEM"),
        "https://example.com/pem-db.json": _pem_db(ECC.generate(curve="P-256"), "AnotherKey="),
    }
    fetched: list[str] = []

    def get(url: str, **kwargs: object) -> _Response:
        fetched.append(url)
        return _Response(responses[url])

    monkeypatch.setattr(build_identity.requests, "get", get)

    key = build_identity._aea_key(_aea(tmp_path / "image.dmg.aea", private_key), pem_db)

    assert base64.b64decode(key) == SYMMETRIC_KEY
    assert fetched == ([] if pem_db is None else [pem_db]) + [KEY_URL]


def test_a_file_which_is_not_an_aea_is_refused(tmp_path: Path) -> None:
    image = tmp_path / "image.dmg"
    image.write_bytes(b"koly" + bytes(64))

    with pytest.raises(ValueError, match="not an Apple Encrypted Archive"):
        build_identity._aea_key(image)


@pytest.mark.parametrize("free", [0, 1 << 40])
def test_a_full_disk_is_not_reported_as_a_decryption_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, free: int
) -> None:
    dmg = tmp_path / "image.dmg"
    dmg.write_bytes(build_identity.AEA_MAGIC + bytes(100))

    def run(*argv: object) -> str:
        # What `aea` prints when it cannot write its output
        raise ProcessExecutionError(["aea"], 1, "", "Authentication failed\nbyte stream write error")

    monkeypatch.setattr(build_identity, "run", run)
    monkeypatch.setattr(build_identity, "_aea_key", lambda *args: "key")
    monkeypatch.setattr(build_identity.shutil, "disk_usage", lambda path: SimpleNamespace(free=free))

    with pytest.raises(OSError, match="not enough free space") as e:
        build_identity._extract_dmg(dmg, tmp_path / "output")
    assert e.value.errno == errno.ENOSPC
