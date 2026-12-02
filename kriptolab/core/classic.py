"""Cipher klasik: Caesar dan Vigenère.

Hanya huruf ASCII (A-Z, a-z) yang digeser. Karakter lain diteruskan apa adanya.
"""

from dataclasses import dataclass

from kriptolab.core.errors import InvalidInputError

_ALPHABET = 26


@dataclass(frozen=True)
class Step:
    source: str
    key: str
    shift: int
    result: str


def _is_ascii_letter(c: str) -> bool:
    return ("A" <= c <= "Z") or ("a" <= c <= "z")


def _shift_char(c: str, shift: int) -> str:
    if not _is_ascii_letter(c):
        return c
    base = ord("A") if c.isupper() else ord("a")
    return chr(base + (ord(c) - base + shift) % _ALPHABET)


def caesar_steps(text: str, shift: int, decrypt: bool = False) -> list[Step]:
    effective = shift % _ALPHABET
    applied = -effective if decrypt else effective
    return [
        Step(source=c, key="", shift=effective, result=_shift_char(c, applied))
        for c in text
        if _is_ascii_letter(c)
    ]


def _caesar(text: str, shift: int) -> str:
    return "".join(_shift_char(c, shift) for c in text)


def caesar_encrypt(text: str, shift: int) -> str:
    return _caesar(text, shift % _ALPHABET)


def caesar_decrypt(text: str, shift: int) -> str:
    return _caesar(text, -(shift % _ALPHABET))


def _clean_key(key: str) -> list[int]:
    shifts = [ord(c.upper()) - ord("A") for c in key if _is_ascii_letter(c)]
    if not shifts:
        raise InvalidInputError("Kunci Vigenère harus berisi huruf")
    return shifts


def vigenere_steps(text: str, key: str, decrypt: bool = False) -> list[Step]:
    shifts = _clean_key(key)
    steps: list[Step] = []
    for c in text:
        if not _is_ascii_letter(c):
            continue
        shift = shifts[len(steps) % len(shifts)]
        result = _shift_char(c, -shift if decrypt else shift)
        steps.append(Step(source=c, key=chr(ord("A") + shift), shift=shift, result=result))
    return steps


def _vigenere(text: str, key: str, decrypt: bool) -> str:
    results = iter(s.result for s in vigenere_steps(text, key, decrypt))
    return "".join(next(results) if _is_ascii_letter(c) else c for c in text)


def vigenere_encrypt(text: str, key: str) -> str:
    return _vigenere(text, key, decrypt=False)


def vigenere_decrypt(text: str, key: str) -> str:
    return _vigenere(text, key, decrypt=True)
