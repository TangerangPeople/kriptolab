import pytest

from kriptolab.core import aes_tool as aes
from kriptolab.core.errors import DecryptionError, InvalidInputError

ERR = "Password salah atau data rusak"


def test_bytes_roundtrip_and_format():
    blob = aes.encrypt_bytes(b"\x00\x01data", "rahasia")
    assert blob.startswith(b"KLAB1")
    assert len(blob) == 5 + 16 + 12 + 6 + 16
    assert aes.decrypt_bytes(blob, "rahasia") == b"\x00\x01data"


def test_text_roundtrip_unicode():  # Review Focus 1
    t = "Halo dunia — café 🔐"
    assert aes.decrypt_text(aes.encrypt_text(t, "pw"), "pw") == t


def test_ciphertext_randomized():
    assert aes.encrypt_text("sama", "pw") != aes.encrypt_text("sama", "pw")


def test_wrong_password():
    tok = aes.encrypt_text("x", "benar")
    with pytest.raises(DecryptionError, match=ERR):
        aes.decrypt_text(tok, "salah")


def test_tampered_data():
    blob = bytearray(aes.encrypt_bytes(b"data", "pw"))
    blob[-1] ^= 1
    with pytest.raises(DecryptionError, match=ERR):
        aes.decrypt_bytes(bytes(blob), "pw")


@pytest.mark.parametrize("blob", [b"", b"KLAB1short", b"XXXXX" + b"\x00" * 60])
def test_truncated_or_foreign_data(blob):  # Review Focus 3
    with pytest.raises(DecryptionError, match=ERR):
        aes.decrypt_bytes(blob, "pw")


def test_invalid_base64():
    with pytest.raises(DecryptionError, match=ERR):
        aes.decrypt_text("bukan base64!!", "pw")


def test_token_with_whitespace():  # Review Focus 2
    tok = aes.encrypt_text("halo", "pw")
    assert aes.decrypt_text(f"  \n{tok}\n ", "pw") == "halo"


def test_empty_password_rejected():
    with pytest.raises(InvalidInputError, match="Password tidak boleh kosong"):
        aes.encrypt_text("x", "")
    with pytest.raises(InvalidInputError, match="Password tidak boleh kosong"):
        aes.decrypt_text("S0xBQjE=", "")


def test_size_limit(monkeypatch):
    monkeypatch.setattr(aes, "MAX_FILE_BYTES", 10)
    with pytest.raises(InvalidInputError, match="50 MB"):
        aes.encrypt_bytes(b"x" * 11, "pw")


def test_filenames():
    assert aes.encrypted_filename("tugas.pdf") == "tugas.pdf.klab"
    assert aes.decrypted_filename("tugas.pdf.klab") == "tugas.pdf"
    assert aes.decrypted_filename("lain.bin") == "lain.bin.dec"
