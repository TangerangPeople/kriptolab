import pytest

from kriptolab.core import rsa_tool as rsa
from kriptolab.core.errors import DecryptionError, InvalidInputError


@pytest.fixture(scope="module")
def keys():
    return rsa.generate_keypair()


def test_pem_format(keys):
    priv, pub = keys
    assert priv.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert pub.startswith(b"-----BEGIN PUBLIC KEY-----")


def test_roundtrip(keys):
    priv, pub = keys
    assert rsa.rsa_decrypt(priv, rsa.rsa_encrypt(pub, "Halo 🔐"), None) == "Halo 🔐"


def test_passphrase_protected_key():
    priv, pub = rsa.generate_keypair("rahasia")
    assert b"ENCRYPTED" in priv
    tok = rsa.rsa_encrypt(pub, "x")
    assert rsa.rsa_decrypt(priv, tok, "rahasia") == "x"
    for bad in (None, "salah"):
        with pytest.raises(DecryptionError, match="Kunci privat atau passphrase tidak valid"):
            rsa.rsa_decrypt(priv, tok, bad)


def test_length_limit_counts_bytes(keys):  # Review Focus 5
    _, pub = keys
    rsa.rsa_encrypt(pub, "é" * 95)  # 190 byte -> ok
    with pytest.raises(InvalidInputError, match="maksimal 190 byte"):
        rsa.rsa_encrypt(pub, "é" * 95 + "a")  # 191 byte


def test_empty_message_rejected(keys):
    _, pub = keys
    with pytest.raises(InvalidInputError, match="Pesan tidak boleh kosong"):
        rsa.rsa_encrypt(pub, "")


def test_invalid_public_key():
    with pytest.raises(InvalidInputError, match="Kunci publik tidak valid"):
        rsa.rsa_encrypt(b"bukan kunci", "x")


def test_invalid_private_key():
    with pytest.raises(DecryptionError, match="Kunci privat atau passphrase tidak valid"):
        rsa.rsa_decrypt(b"bukan kunci", "AAAA")


def test_wrong_key_pair(keys):
    _, pub = keys
    other_priv, _ = rsa.generate_keypair()
    with pytest.raises(DecryptionError, match="kunci tidak cocok"):
        rsa.rsa_decrypt(other_priv, rsa.rsa_encrypt(pub, "x"))


def test_bad_base64(keys):
    priv, _ = keys
    with pytest.raises(DecryptionError, match="kunci tidak cocok"):
        rsa.rsa_decrypt(priv, "bukan base64!!")


def test_token_with_whitespace(keys):  # Review Focus 2
    priv, pub = keys
    assert rsa.rsa_decrypt(priv, "\n " + rsa.rsa_encrypt(pub, "ok") + " \n") == "ok"


def test_small_public_key_rejected():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as crsa

    small = crsa.generate_private_key(public_exponent=65537, key_size=1024)
    pem = small.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with pytest.raises(InvalidInputError, match="minimal RSA-2048"):
        rsa.rsa_encrypt(pem, "x" * 100)
