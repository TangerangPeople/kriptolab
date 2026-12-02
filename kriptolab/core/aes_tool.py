"""AES-256-GCM berbasis password.

Format: MAGIC (5 B) | salt (16 B) | nonce (12 B) | ciphertext + tag (16 B).
Kunci 32 byte diturunkan dari password dengan PBKDF2-HMAC-SHA256.
"""

import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from kriptolab.core.errors import DecryptionError, InvalidInputError

MAGIC = b"KLAB1"
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
ITERATIONS = 600_000
MAX_FILE_BYTES = 50 * 1024 * 1024
FILE_EXT = ".klab"

_HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN
_DECRYPT_ERROR = "Password salah atau data rusak"


def _check_password(password: str) -> None:
    if not password:
        raise InvalidInputError("Password tidak boleh kosong")


def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN, salt=salt, iterations=ITERATIONS)
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, password: str) -> bytes:
    _check_password(password)
    if len(data) > MAX_FILE_BYTES:
        raise InvalidInputError("Ukuran data melebihi 50 MB")
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(_derive_key(password, salt)).encrypt(nonce, data, MAGIC)
    return MAGIC + salt + nonce + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    _check_password(password)
    if len(blob) < _HEADER_LEN + TAG_LEN or not blob.startswith(MAGIC):
        raise DecryptionError(_DECRYPT_ERROR)
    salt = blob[len(MAGIC) : len(MAGIC) + SALT_LEN]
    nonce = blob[len(MAGIC) + SALT_LEN : _HEADER_LEN]
    try:
        return AESGCM(_derive_key(password, salt)).decrypt(nonce, blob[_HEADER_LEN:], MAGIC)
    except InvalidTag as exc:
        raise DecryptionError(_DECRYPT_ERROR) from exc


def encrypt_text(text: str, password: str) -> str:
    return base64.b64encode(encrypt_bytes(text.encode("utf-8"), password)).decode("ascii")


def decrypt_text(token: str, password: str) -> str:
    _check_password(password)
    try:
        blob = base64.b64decode("".join(token.split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DecryptionError(_DECRYPT_ERROR) from exc
    try:
        return decrypt_bytes(blob, password).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecryptionError(_DECRYPT_ERROR) from exc


def encrypted_filename(name: str) -> str:
    return name + FILE_EXT


def decrypted_filename(name: str) -> str:
    if name.endswith(FILE_EXT) and len(name) > len(FILE_EXT):
        return name[: -len(FILE_EXT)]
    return name + ".dec"
