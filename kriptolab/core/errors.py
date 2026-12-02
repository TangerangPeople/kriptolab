"""Hierarki exception KriptoLab. UI menangkap CryptoAppError dan menampilkan pesannya."""


class CryptoAppError(Exception):
    """Induk semua error yang boleh ditampilkan ke pengguna."""


class InvalidInputError(CryptoAppError):
    """Input pengguna tidak valid (kunci, password, ukuran, dll)."""


class DecryptionError(CryptoAppError):
    """Dekripsi gagal: kunci/password salah atau data rusak."""
