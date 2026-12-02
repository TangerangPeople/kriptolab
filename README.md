# 🔐 KriptoLab

Aplikasi enkripsi & dekripsi untuk proyek mata kuliah **Keamanan Komputer**.
Menggabungkan cipher klasik (untuk belajar) dan kriptografi modern (untuk dipakai sungguhan).

| Tab | Algoritma | Untuk |
|---|---|---|
| Caesar | Geser huruf *k* posisi | Teks, dengan tabel langkah |
| Vigenère | Geser per huruf kunci | Teks, dengan tabel langkah |
| AES (Teks & File) | AES-256-GCM + PBKDF2-SHA256 (600.000 iterasi) | Teks & file ≤ 50 MB |
| RSA | RSA-2048 + OAEP-SHA256 | Pesan ≤ 190 byte, buat pasangan kunci |

Dokumen: [PRD](docs/superpowers/specs/2026-12-02-cryptoapp-prd.md) · [Rencana implementasi](docs/superpowers/plans/2026-12-02-kriptolab.md)

## Instalasi

Butuh Python 3.11 atau lebih baru.

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

## Menjalankan

```bash
streamlit run kriptolab/app.py
```

Browser terbuka otomatis di `http://localhost:8501`.

## Menjalankan test

```bash
python -m pytest -v
```

## Struktur

```
kriptolab/core/   logika kriptografi murni (tanpa UI), diuji penuh
  errors.py       CryptoAppError, InvalidInputError, DecryptionError
  classic.py      Caesar, Vigenère, tabel langkah
  aes_tool.py     AES-256-GCM; format: KLAB1 | salt 16 | nonce 12 | ciphertext+tag
  rsa_tool.py     RSA-2048 OAEP
kriptolab/app.py  UI Streamlit (4 tab)
tests/            pytest
```

## Skenario demo (±10 menit)

1. **Caesar** (2 menit): enkripsi `Hello, World!` shift 3 → `Khoor, Zruog!`. Buka "Lihat langkah-langkah".
   Tunjukkan kelemahannya: hanya 26 kunci. Coba dekripsi `Khoor, Zruog!` dengan shift 1, 2, 3 sampai terbaca (brute force).
2. **Vigenère** (2 menit): `ATTACKATDAWN` + kunci `LEMON` → `LXFOPVEFRNHR`. Tunjukkan huruf `A` yang sama menjadi huruf berbeda.
3. **AES teks** (2 menit): enkripsi `Rahasia negara` dengan password `kuliah2026`. Enkripsi lagi → hasil berbeda (salt & nonce acak).
   Dekripsi dengan password `salah` → muncul "Password salah atau data rusak".
4. **AES file** (2 menit): enkripsi sebuah PDF → unduh `.pdf.klab`, coba buka (tidak bisa). Dekripsi → PDF terbuka lagi.
5. **RSA** (2 menit): buat pasangan kunci dengan passphrase `rahasia`. Salin kunci publik → enkripsi pesan.
   Salin kunci privat + ciphertext → dekripsi dengan passphrase. Jelaskan kenapa RSA hanya untuk data kecil.

## Catatan keamanan

- AES memakai mode GCM (terautentikasi). Data yang diubah atau password salah selalu ditolak.
- Salt dan nonce acak (`os.urandom`) setiap kali enkripsi.
- Aplikasi tidak menyimpan apa pun ke disk. File hasil hanya diberikan lewat tombol unduh.
- Cipher klasik **tidak aman** dan hanya untuk pembelajaran.
