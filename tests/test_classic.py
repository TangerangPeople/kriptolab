import pytest

from kriptolab.core.classic import caesar_decrypt, caesar_encrypt, caesar_steps


def test_caesar_known_vector():
    assert caesar_encrypt("Hello, World!", 3) == "Khoor, Zruog!"


def test_caesar_roundtrip():
    t = "Keamanan Komputer 2026!"
    assert caesar_decrypt(caesar_encrypt(t, 7), 7) == t


def test_caesar_wraps_alphabet():
    assert caesar_encrypt("xyz XYZ", 3) == "abc ABC"


def test_caesar_shift_normalized():  # Review Focus 4
    assert caesar_encrypt("abc", 29) == caesar_encrypt("abc", 3)
    assert caesar_encrypt("abc", -3) == "xyz"
    assert caesar_encrypt("abc", 1000) == caesar_encrypt("abc", 1000 % 26)


def test_caesar_non_ascii_passthrough():  # Review Focus 1
    assert caesar_encrypt("café 🔐", 1) == "dbgé 🔐"


def test_caesar_empty():
    assert caesar_encrypt("", 5) == ""


def test_caesar_steps():
    steps = caesar_steps("Hi!", 3)
    assert [(s.source, s.result, s.shift) for s in steps] == [("H", "K", 3), ("i", "l", 3)]
    assert [s.result for s in caesar_steps("Kl", 3, decrypt=True)] == ["H", "i"]


from kriptolab.core.classic import vigenere_decrypt, vigenere_encrypt, vigenere_steps  # noqa: E402
from kriptolab.core.errors import InvalidInputError  # noqa: E402


def test_vigenere_known_vector():
    assert vigenere_encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR"


def test_vigenere_key_case_insensitive_and_skips_nonletters():
    assert vigenere_encrypt("attack at dawn", "lemon") == "lxfopv ef rnhr"
    assert vigenere_encrypt("ATTACKATDAWN", "le-mon 1") == "LXFOPVEFRNHR"


def test_vigenere_roundtrip_unicode():  # Review Focus 1
    t = "Rahasia négara 🔐 no. 7"
    assert vigenere_decrypt(vigenere_encrypt(t, "KUNCI"), "KUNCI") == t


@pytest.mark.parametrize("bad_key", ["", "123", "  !! "])
def test_vigenere_invalid_key(bad_key):
    with pytest.raises(InvalidInputError, match="Kunci Vigenère harus berisi huruf"):
        vigenere_encrypt("abc", bad_key)


def test_vigenere_steps():
    steps = vigenere_steps("AT", "LE")
    assert [(s.source, s.key, s.shift, s.result) for s in steps] == [
        ("A", "L", 11, "L"),
        ("T", "E", 4, "X"),
    ]
