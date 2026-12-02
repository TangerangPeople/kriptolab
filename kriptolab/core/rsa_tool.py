"""RSA-2048 dengan padding OAEP (MGF1-SHA256, SHA256)."""

import base64
import binascii

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from kriptolab.core.errors import DecryptionError, InvalidInputError

KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537
MAX_PLAINTEXT_BYTES = 190  # 2048/8 - 2*32 - 2

_PADDING = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_BAD_PRIVATE = "Kunci privat atau passphrase tidak valid"
_BAD_DECRYPT = "Dekripsi gagal: kunci tidak cocok atau data rusak"


def generate_keypair(passphrase: str | None = None) -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=KEY_SIZE)
    encryption: serialization.KeySerializationEncryption
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def rsa_encrypt(public_pem: bytes, message: str) -> str:
    if not message:
        raise InvalidInputError("Pesan tidak boleh kosong")
    data = message.encode("utf-8")
    if len(data) > MAX_PLAINTEXT_BYTES:
        raise InvalidInputError(
            f"Pesan terlalu panjang: maksimal {MAX_PLAINTEXT_BYTES} byte untuk RSA-2048"
        )
    try:
        public_key = serialization.load_pem_public_key(public_pem)
    except (ValueError, TypeError) as exc:
        raise InvalidInputError("Kunci publik tidak valid") from exc
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise InvalidInputError("Kunci publik tidak valid")
    if public_key.key_size < KEY_SIZE:
        raise InvalidInputError("Kunci publik tidak valid (minimal RSA-2048)")
    return base64.b64encode(public_key.encrypt(data, _PADDING)).decode("ascii")


def rsa_decrypt(private_pem: bytes, token: str, passphrase: str | None = None) -> str:
    password = passphrase.encode("utf-8") if passphrase else None
    try:
        private_key = serialization.load_pem_private_key(private_pem, password=password)
    except (ValueError, TypeError) as exc:
        raise DecryptionError(_BAD_PRIVATE) from exc
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise DecryptionError(_BAD_PRIVATE)
    try:
        ciphertext = base64.b64decode("".join(token.split()), validate=True)
        return private_key.decrypt(ciphertext, _PADDING).decode("utf-8")
    except (binascii.Error, ValueError) as exc:  # UnicodeDecodeError is a ValueError
        raise DecryptionError(_BAD_DECRYPT) from exc
