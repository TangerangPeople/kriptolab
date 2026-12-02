# KriptoLab Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Membangun aplikasi web lokal KriptoLab untuk enkripsi/dekripsi dengan Caesar, Vigenère, AES-256-GCM (teks & file), dan RSA-2048-OAEP.

**Architecture:** Logika kriptografi murni ada di paket `kriptolab/core` (tanpa UI, diuji penuh dengan pytest). `kriptolab/app.py` adalah UI Streamlit satu halaman dengan 4 tab yang hanya memanggil `core` dan menampilkan `CryptoAppError` sebagai `st.error`.

**Tech Stack:** Python ≥ 3.11, `cryptography` ≥ 42, `streamlit` ≥ 1.30, `pytest` ≥ 8.

**Spec:** `docs/superpowers/specs/2026-12-02-cryptoapp-prd.md`

## Global Constraints

- Python ≥ 3.11; dependensi hanya `cryptography>=42`, `streamlit>=1.30`; dev: `pytest>=8`.
- Jangan pernah memakai AES-ECB, nonce/IV tetap, password mentah sebagai kunci, atau RSA tanpa padding.
- Keacakan hanya dari `os.urandom`.
- Semua error dari `core` turunan `CryptoAppError`; UI tidak boleh menampilkan traceback.
- Aplikasi tidak menulis apa pun ke disk; file hasil hanya lewat `st.download_button`.
- Teks UI dan pesan error berbahasa Indonesia; identifier kode berbahasa Inggris.
- "Huruf" = ASCII `A–Z`/`a–z` saja (jangan pakai `str.isalpha()`, karena `é` dianggap huruf).
- Format AES: `b"KLAB1"` ‖ salt 16 B ‖ nonce 12 B ‖ ciphertext+tag; PBKDF2-HMAC-SHA256 600.000 iterasi; kunci 32 B.
- Batas: file AES 50 MB (`50 * 1024 * 1024`), pesan RSA 190 byte UTF-8.

## Review Focus

1. **Teks Unicode** (huruf beraksen `é`, emoji `🔐`, teks Indonesia): cipher klasik meneruskan non-ASCII apa adanya; AES teks round-trip utuh. → test di Task 1, 2, 3.
2. **Ciphertext hasil copy-paste dengan spasi/baris baru di awal/akhir**: dekripsi AES teks dan RSA tetap berhasil (input di-`strip()`). → test di Task 3, 4.
3. **Data AES terpotong lebih pendek dari header** (mis. 10 byte): `DecryptionError`, bukan `IndexError`/`InvalidTag` mentah. → test di Task 3.
4. **Shift Caesar negatif atau sangat besar** (`-3`, `29`, `1000`): dinormalisasi `mod 26`. → test di Task 1.
5. **Pesan RSA multibyte** tepat 190 byte vs 191 byte (dihitung byte UTF-8, bukan jumlah karakter). → test di Task 4.

## File Structure

```
requirements.txt          # dependensi runtime + dev
README.md                 # cara instal, menjalankan, skenario demo
kriptolab/__init__.py
kriptolab/core/__init__.py
kriptolab/core/errors.py  # hierarki exception
kriptolab/core/classic.py # Caesar, Vigenère, Step
kriptolab/core/aes_tool.py
kriptolab/core/rsa_tool.py
kriptolab/app.py          # UI Streamlit
tests/test_classic.py
tests/test_aes_tool.py
tests/test_rsa_tool.py
tests/test_app.py
```

---

### Task 1: Setup proyek, errors, dan Caesar cipher

**Files:**
- Create: `requirements.txt`, `.gitignore`, `kriptolab/__init__.py`, `kriptolab/core/__init__.py`, `kriptolab/core/errors.py`, `kriptolab/core/classic.py`
- Test: `tests/test_classic.py`

**Interfaces:**
- Produces:
  - `errors.py`: `class CryptoAppError(Exception)`, `class InvalidInputError(CryptoAppError)`, `class DecryptionError(CryptoAppError)`
  - `classic.py`: `@dataclass(frozen=True) class Step: source: str; key: str; shift: int; result: str`
  - `caesar_encrypt(text: str, shift: int) -> str`
  - `caesar_decrypt(text: str, shift: int) -> str`
  - `caesar_steps(text: str, shift: int, decrypt: bool = False) -> list[Step]` — satu `Step` per huruf (non-huruf dilewati); `key` = `""`, `shift` = pergeseran efektif 0–25 yang dipakai.

- [ ] **Step 1: Setup**

`git init`; `python -m venv .venv`; aktifkan; `requirements.txt` berisi `cryptography>=42`, `streamlit>=1.30`, `pytest>=8`; `pip install -r requirements.txt`. `.gitignore`: `.venv/`, `__pycache__/`, `.pytest_cache/`.

- [ ] **Step 2: Write the failing tests** (`tests/test_classic.py`)

```python
from kriptolab.core.classic import caesar_encrypt, caesar_decrypt, caesar_steps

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
```

- [ ] **Step 3: Run** `python -m pytest tests/test_classic.py -v` — Expected: FAIL (`ModuleNotFoundError`).

- [ ] **Step 4: Implement** `errors.py` and the Caesar functions in `classic.py`. Satu helper privat `_shift_char(c: str, shift: int) -> str` yang hanya menggeser ASCII letters, dipakai ulang oleh Vigenère di Task 2.

- [ ] **Step 5: Run** `python -m pytest tests/test_classic.py -v` — Expected: 7 passed.

- [ ] **Step 6: Commit** — `git add . && git commit -m "feat: project setup and Caesar cipher"`

---

### Task 2: Vigenère cipher

**Files:**
- Modify: `kriptolab/core/classic.py`
- Test: `tests/test_classic.py`

**Interfaces:**
- Consumes: `Step`, `_shift_char`, `InvalidInputError`
- Produces:
  - `vigenere_encrypt(text: str, key: str) -> str`
  - `vigenere_decrypt(text: str, key: str) -> str`
  - `vigenere_steps(text: str, key: str, decrypt: bool = False) -> list[Step]` — `key` = huruf kunci kapital yang dipakai, `shift` = 0–25.
  - Kunci dibersihkan: hanya ASCII letters dipakai, tidak peka kapital. Tidak ada huruf → `InvalidInputError("Kunci Vigenère harus berisi huruf")`. Indeks kunci hanya maju pada huruf teks.

- [ ] **Step 1: Write the failing tests** (tambahkan)

```python
import pytest
from kriptolab.core.classic import vigenere_encrypt, vigenere_decrypt, vigenere_steps
from kriptolab.core.errors import InvalidInputError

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
    assert [(s.source, s.key, s.shift, s.result) for s in steps] == [("A", "L", 11, "L"), ("T", "E", 4, "X")]
```

- [ ] **Step 2: Run** `python -m pytest tests/test_classic.py -v` — Expected: new tests FAIL (`ImportError`).
- [ ] **Step 3: Implement** the three Vigenère functions in `classic.py`.
- [ ] **Step 4: Run** `python -m pytest tests/test_classic.py -v` — Expected: all pass.
- [ ] **Step 5: Commit** — `git commit -am "feat: Vigenere cipher"`

---

### Task 3: AES-256-GCM (teks & file)

**Files:**
- Create: `kriptolab/core/aes_tool.py`
- Test: `tests/test_aes_tool.py`

**Interfaces:**
- Consumes: `InvalidInputError`, `DecryptionError`
- Produces:
  - Konstanta: `MAGIC = b"KLAB1"`, `SALT_LEN = 16`, `NONCE_LEN = 12`, `ITERATIONS = 600_000`, `MAX_FILE_BYTES = 50 * 1024 * 1024`, `FILE_EXT = ".klab"`
  - `encrypt_bytes(data: bytes, password: str) -> bytes`
  - `decrypt_bytes(blob: bytes, password: str) -> bytes`
  - `encrypt_text(text: str, password: str) -> str` — Base64 standar dari `encrypt_bytes(text.encode("utf-8"))`
  - `decrypt_text(token: str, password: str) -> str` — `token.strip()` dulu
  - `encrypted_filename(name: str) -> str` → `name + ".klab"`
  - `decrypted_filename(name: str) -> str` → hapus akhiran `.klab`; kalau tidak ada akhiran itu → `name + ".dec"`
- Aturan error:
  - password kosong → `InvalidInputError("Password tidak boleh kosong")` (encrypt dan decrypt)
  - `len(data) > MAX_FILE_BYTES` → `InvalidInputError("Ukuran data melebihi 50 MB")`
  - magic salah, data terlalu pendek, `InvalidTag`, Base64 tidak valid, hasil bukan UTF-8 → `DecryptionError("Password salah atau data rusak")`

Kunci = `PBKDF2HMAC(SHA256, length=32, salt, ITERATIONS).derive(password.encode("utf-8"))`; cipher = `AESGCM(key)`; `associated_data=MAGIC`.

- [ ] **Step 1: Write the failing tests**

```python
import base64, pytest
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

def test_size_limit(monkeypatch):
    monkeypatch.setattr(aes, "MAX_FILE_BYTES", 10)
    with pytest.raises(InvalidInputError, match="50 MB"):
        aes.encrypt_bytes(b"x" * 11, "pw")

def test_filenames():
    assert aes.encrypted_filename("tugas.pdf") == "tugas.pdf.klab"
    assert aes.decrypted_filename("tugas.pdf.klab") == "tugas.pdf"
    assert aes.decrypted_filename("lain.bin") == "lain.bin.dec"
```

- [ ] **Step 2: Run** `python -m pytest tests/test_aes_tool.py -v` — Expected: FAIL (`ImportError`).
- [ ] **Step 3: Implement** `aes_tool.py` per Interfaces. Pesan batas ukuran tetap "50 MB" walau konstanta di-monkeypatch.
- [ ] **Step 4: Run** `python -m pytest tests/test_aes_tool.py -v` — Expected: all pass (±10 detik karena PBKDF2 600k).
- [ ] **Step 5: Commit** — `git add . && git commit -m "feat: AES-256-GCM text and file encryption"`

---

### Task 4: RSA-2048 OAEP

**Files:**
- Create: `kriptolab/core/rsa_tool.py`
- Test: `tests/test_rsa_tool.py`

**Interfaces:**
- Consumes: `InvalidInputError`, `DecryptionError`
- Produces:
  - `KEY_SIZE = 2048`, `MAX_PLAINTEXT_BYTES = 190`
  - `generate_keypair(passphrase: str | None = None) -> tuple[bytes, bytes]` → `(private_pem, public_pem)`; privat PKCS8, dienkripsi `BestAvailableEncryption` bila passphrase tidak kosong; publik SubjectPublicKeyInfo; exponent 65537.
  - `rsa_encrypt(public_pem: bytes, message: str) -> str` (Base64)
  - `rsa_decrypt(private_pem: bytes, token: str, passphrase: str | None = None) -> str` — `token.strip()` dulu
- Padding: `OAEP(mgf=MGF1(SHA256()), algorithm=SHA256(), label=None)`.
- Aturan error:
  - PEM publik tidak valid → `InvalidInputError("Kunci publik tidak valid")`
  - pesan > 190 byte UTF-8 → `InvalidInputError("Pesan terlalu panjang: maksimal 190 byte untuk RSA-2048")`
  - pesan kosong → `InvalidInputError("Pesan tidak boleh kosong")`
  - PEM privat tidak valid, passphrase salah/kurang → `DecryptionError("Kunci privat atau passphrase tidak valid")`
  - Base64 rusak / kunci tidak cocok → `DecryptionError("Dekripsi gagal: kunci tidak cocok atau data rusak")`

- [ ] **Step 1: Write the failing tests**

```python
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
    rsa.rsa_encrypt(pub, "é" * 95)  # 190 byte → ok
    with pytest.raises(InvalidInputError, match="maksimal 190 byte"):
        rsa.rsa_encrypt(pub, "é" * 95 + "a")  # 191 byte

def test_invalid_public_key():
    with pytest.raises(InvalidInputError, match="Kunci publik tidak valid"):
        rsa.rsa_encrypt(b"bukan kunci", "x")

def test_wrong_key_pair(keys):
    _, pub = keys
    other_priv, _ = rsa.generate_keypair()
    with pytest.raises(DecryptionError, match="kunci tidak cocok"):
        rsa.rsa_decrypt(other_priv, rsa.rsa_encrypt(pub, "x"))

def test_token_with_whitespace(keys):  # Review Focus 2
    priv, pub = keys
    assert rsa.rsa_decrypt(priv, "\n " + rsa.rsa_encrypt(pub, "ok") + " \n") == "ok"
```

- [ ] **Step 2: Run** `python -m pytest tests/test_rsa_tool.py -v` — Expected: FAIL (`ImportError`).
- [ ] **Step 3: Implement** `rsa_tool.py` per Interfaces. Untuk kunci privat terenkripsi tanpa passphrase, `load_pem_private_key` melempar `TypeError` → petakan ke `DecryptionError`, sama seperti `ValueError`.
- [ ] **Step 4: Run** `python -m pytest tests/test_rsa_tool.py -v` — Expected: all pass.
- [ ] **Step 5: Commit** — `git add . && git commit -m "feat: RSA-2048 OAEP key generation and encryption"`

---

### Task 5: UI Streamlit + README

**Files:**
- Create: `kriptolab/app.py`, `README.md`
- Test: `tests/test_app.py`

**Interfaces:**
- Consumes: semua fungsi publik Task 1–4.
- Produces: `main() -> None` dipanggil di akhir `app.py`. Jalankan dengan `streamlit run kriptolab/app.py`.
- Tata letak mengikuti sketsa PRD F5: `st.title("🔐 KriptoLab")`, `st.tabs(["Caesar", "Vigenère", "AES (Teks & File)", "RSA"])`.
- Widget key wajib (dipakai test): `caesar_mode` (radio "Enkripsi"/"Dekripsi"), `caesar_text` (text_area), `caesar_shift` (number_input, default 3), `caesar_btn`; analog `vig_mode`, `vig_text`, `vig_key`, `vig_btn`; `aes_text_mode`, `aes_text`, `aes_pw` (type password), `aes_text_btn`, `aes_file` (file_uploader), `aes_file_mode`, `aes_file_pw`, `aes_file_btn`; `rsa_gen_pass`, `rsa_gen_btn`, `rsa_pub`, `rsa_msg`, `rsa_enc_btn`, `rsa_priv`, `rsa_token`, `rsa_dec_pass`, `rsa_dec_btn`.
- Hasil teks ditampilkan dengan `st.code(hasil, language=None)` (ada tombol salin). Langkah klasik di `st.expander("Lihat langkah-langkah")` sebagai `st.dataframe` dari `Step`. Tiap tab punya `st.expander("Tentang algoritma ini")` berisi 3–5 kalimat + kelemahan.
- File: setelah proses, `st.download_button` dengan nama dari `encrypted_filename`/`decrypted_filename`. Kunci RSA hasil generate disimpan di `st.session_state` dan disediakan dua `download_button` (`private_key.pem`, `public_key.pem`).
- Setiap pemanggilan `core` dibungkus `try/except CryptoAppError as e: st.error(str(e))`.

- [ ] **Step 1: Write the failing tests** (`tests/test_app.py`)

```python
from streamlit.testing.v1 import AppTest

APP = "kriptolab/app.py"

def test_app_loads_without_error():
    at = AppTest.from_file(APP).run()
    assert not at.exception
    assert len(at.tabs) == 4

def test_caesar_flow():
    at = AppTest.from_file(APP).run()
    at.text_area(key="caesar_text").input("Hello, World!")
    at.number_input(key="caesar_shift").set_value(3)
    at.button(key="caesar_btn").click().run()
    assert at.code[0].value == "Khoor, Zruog!"

def test_vigenere_bad_key_shows_error():
    at = AppTest.from_file(APP).run()
    at.text_area(key="vig_text").input("abc")
    at.text_input(key="vig_key").input("123")
    at.button(key="vig_btn").click().run()
    assert not at.exception
    assert "Kunci Vigenère harus berisi huruf" in at.error[0].value

def test_aes_wrong_password_shows_error():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.radio(key="aes_text_mode").set_value("Dekripsi")
    at.text_area(key="aes_text").input("S0xBQjE=")
    at.text_input(key="aes_pw").input("pw")
    at.button(key="aes_text_btn").click().run()
    assert "Password salah atau data rusak" in at.error[0].value
```

- [ ] **Step 2: Run** `python -m pytest tests/test_app.py -v` — Expected: FAIL (file tidak ada).
- [ ] **Step 3: Implement** `app.py` — satu fungsi per tab (`render_caesar()`, `render_vigenere()`, `render_aes()`, `render_rsa()`), dipanggil dari `main()`.
- [ ] **Step 4: Run** `python -m pytest -v` — Expected: semua test di semua file lulus.
- [ ] **Step 5: Uji manual** — `streamlit run kriptolab/app.py`; enkripsi lalu dekripsi sebuah PDF kecil, cek file hasil terbuka; generate kunci RSA dengan passphrase, enkripsi dan dekripsi satu pesan.
- [ ] **Step 6: Write `README.md`** — deskripsi singkat, cara instal (venv + `pip install -r requirements.txt`), cara menjalankan, cara menjalankan test, dan **skenario demo** 10 menit (Caesar → brute force 26 kemungkinan sebagai contoh kelemahan → Vigenère → AES teks dengan password salah → AES file → RSA).
- [ ] **Step 7: Commit** — `git add . && git commit -m "feat: Streamlit UI and README"`
