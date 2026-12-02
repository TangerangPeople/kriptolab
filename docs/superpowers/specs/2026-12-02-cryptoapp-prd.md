# PRD — KriptoLab: Aplikasi Enkripsi & Dekripsi

**Mata kuliah:** Keamanan Komputer (Semester 7)
**Tanggal:** 2 Desember 2026
**Status:** Draf — semua keputusan di bawah adalah usulan Claude (tidak ada ketentuan dosen), silakan dikoreksi.

---

## 1. Latar Belakang & Tujuan

Proyek mata kuliah Keamanan Komputer: membangun aplikasi yang dapat mengenkripsi dan mendekripsi data. Tidak ada ketentuan khusus dari dosen, sehingga aplikasi dirancang untuk memenuhi dua hal sekaligus:

1. **Edukatif** — memperlihatkan perbedaan kriptografi klasik (mudah dipecahkan) dan modern (aman), termasuk langkah-langkah prosesnya, supaya mudah dijelaskan saat presentasi.
2. **Praktis** — benar-benar bisa dipakai mengamankan teks dan file dengan algoritma standar industri.

**Ukuran keberhasilan:**
- Semua fitur bisa didemokan dalam satu sesi presentasi ±10 menit tanpa error.
- Setiap algoritma punya pengujian otomatis (unit test) yang lulus.
- Penyusun bisa menjelaskan *mengapa* setiap pilihan kriptografi (AES-GCM, PBKDF2, RSA-OAEP) aman.

## 2. Pengguna

| Pengguna | Kebutuhan |
|---|---|
| Mahasiswa penyusun (penyaji) | Mendemokan fitur, menjelaskan cara kerja algoritma |
| Dosen & teman kelas (penonton/penguji) | Melihat hasil enkripsi/dekripsi, mencoba sendiri |
| Pengguna umum | Mengenkripsi teks atau file pribadi dengan password |

## 3. Goals, Non-Goals, Anti-Goals

**Goals**
- G1. Enkripsi/dekripsi teks dengan cipher klasik **Caesar** dan **Vigenère**, lengkap dengan tampilan langkah per huruf.
- G2. Enkripsi/dekripsi **teks dan file** dengan **AES-256-GCM** berbasis password.
- G3. Pembuatan pasangan kunci **RSA-2048** serta enkripsi/dekripsi pesan pendek dengan **RSA-OAEP**.
- G4. Antarmuka web lokal yang sederhana (satu halaman, beberapa tab).
- G5. Pesan error yang ramah (password salah, data rusak, input kosong) — aplikasi tidak pernah crash.

**Non-Goals** (sengaja tidak dikerjakan)
- Login/akun pengguna, database, penyimpanan cloud.
- Aplikasi mobile atau deploy ke internet.
- Mengimplementasikan AES/RSA dari nol (memakai library teruji `cryptography`).
- Enkripsi hibrida RSA+AES untuk file besar, tanda tangan digital, steganografi (kandidat pengembangan lanjutan).

**Anti-Goals** (gagal walaupun "berjalan")
- Memakai mode/praktik tidak aman: AES-ECB, IV/nonce tetap, password langsung dipakai sebagai kunci, RSA tanpa padding.
- Menyimpan password atau kunci privat tanpa sepengetahuan pengguna (ke file log, dsb).
- Dekripsi dengan password salah menghasilkan "sampah" diam-diam — harus terdeteksi dan dilaporkan.

## 4. Fitur & Kriteria Penerimaan

### F1. Caesar Cipher
- Input: teks, pergeseran (shift) bilangan bulat; nilai berapa pun dinormalisasi `shift mod 26`.
- Hanya huruf A–Z/a–z yang digeser, kapital dipertahankan; karakter lain (angka, spasi, tanda baca, huruf non-Latin, emoji) tidak berubah.
- `decrypt(encrypt(t, k), k) == t` untuk semua teks.
- Contoh baku: `encrypt("Hello, World!", 3) == "Khoor, Zruog!"`.
- Menampilkan tabel langkah: huruf asal → huruf hasil.

### F2. Vigenère Cipher
- Input: teks, kunci berupa huruf saja (minimal 1 huruf; tidak peka kapital). Kunci kosong/tanpa huruf → error "Kunci Vigenère harus berisi huruf".
- Indeks kunci hanya maju pada huruf; non-huruf diteruskan apa adanya.
- Contoh baku: `encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR"`.
- Menampilkan tabel langkah: huruf, huruf kunci, pergeseran, hasil.

### F3. AES-256-GCM (Teks & File)
- Kunci diturunkan dari password dengan **PBKDF2-HMAC-SHA256, 600.000 iterasi**, salt acak 16 byte.
- Nonce acak 12 byte per enkripsi. Tag autentikasi 16 byte (bawaan GCM).
- Format keluaran biner: `b"KLAB1"` (5 byte, penanda versi) ‖ salt (16) ‖ nonce (12) ‖ ciphertext+tag.
- Teks: hasil ditampilkan sebagai Base64 agar bisa disalin. File: hasil diunduh sebagai `<nama asli>.klab`; dekripsi file `.klab` mengembalikan nama asli tanpa `.klab`.
- Enkripsi teks yang sama dua kali menghasilkan ciphertext berbeda (karena salt & nonce acak).
- Password salah / data diubah / data terpotong / bukan format KLAB1 → error "Password salah atau data rusak" (tanpa crash).
- Password kosong ditolak. Ukuran file maksimum **50 MB**.

### F4. RSA-2048 (OAEP-SHA256)
- Tombol "Buat Pasangan Kunci" menghasilkan kunci publik & privat format PEM, bisa diunduh. Kunci privat opsional dilindungi passphrase.
- Enkripsi: kunci publik PEM + pesan → ciphertext Base64. Batas pesan **190 byte UTF-8**; lebih dari itu → error yang menjelaskan batas tersebut.
- Dekripsi: kunci privat PEM (+ passphrase bila ada) + ciphertext → pesan asli.
- Kunci PEM tidak valid, passphrase salah, atau ciphertext bukan pasangan kunci → error yang ramah.

### F5. Antarmuka
Satu halaman web lokal dengan 4 tab:

```
┌──────────────────────────────────────────────────────┐
│ 🔐 KriptoLab                                          │
│ [Caesar] [Vigenère] [AES (Teks & File)] [RSA]        │
├──────────────────────────────────────────────────────┤
│ Mode: (•) Enkripsi  ( ) Dekripsi                      │
│ Teks:   [______________________________]              │
│ Shift:  [ 3 ]                                         │
│ [ Proses ]                                            │
│ Hasil:  [Khoor, Zruog!                ] [Salin]       │
│ ▸ Lihat langkah-langkah (tabel)                       │
│ ▸ Tentang algoritma ini (penjelasan singkat + kelemahan)│
└──────────────────────────────────────────────────────┘
```

Setiap tab memiliki bagian "Tentang algoritma ini" berisi penjelasan 3–5 kalimat dan kelemahannya (mis. Caesar hanya 26 kemungkinan kunci → bisa di-brute force).

## 5. Pendekatan yang Dipertimbangkan

| Pendekatan | Kelebihan | Kekurangan |
|---|---|---|
| **A. Python + Streamlit + `cryptography`** *(dipilih)* | Cepat dibuat, UI web tanpa HTML/JS, library kripto teruji, mudah dites dengan pytest | Perlu Python terpasang saat demo; tampilan kurang bebas dikustomisasi |
| B. Web statis HTML/JS + Web Crypto API | Jalan di browser mana pun, bisa di-hosting | Pengujian & penanganan file lebih repot; logika kripto bercampur UI |
| C. Aplikasi desktop Python (Tkinter/PyQt) | Terasa seperti aplikasi "sungguhan" | Kode UI jauh lebih banyak, waktu habis untuk tata letak |

**Alasan memilih A:** fokus mata kuliah ada di kriptografinya, bukan di UI. Streamlit membuat UI hanya beberapa baris, logika kripto dipisahkan dalam modul `core` yang bisa diuji penuh.

## 6. Arsitektur & Teknologi

- **Bahasa:** Python ≥ 3.11
- **Library:** `cryptography` ≥ 42, `streamlit` ≥ 1.30, `pytest` ≥ 8 (dev)
- **Struktur:**
  ```
  kriptolab/
    core/            # logika murni, tanpa UI, diuji penuh
      errors.py      # CryptoAppError, InvalidInputError, DecryptionError
      classic.py     # Caesar & Vigenère + langkah
      aes_tool.py    # AES-256-GCM + PBKDF2
      rsa_tool.py    # RSA-2048 OAEP
    app.py           # UI Streamlit (memanggil core saja)
  tests/
  ```
- Semua error dari `core` adalah turunan `CryptoAppError`; UI menangkapnya dan menampilkan `st.error(pesan)`.
- Tidak ada data yang ditulis ke disk oleh aplikasi; file hasil hanya diberikan lewat tombol unduh.

## 7. Kebutuhan Keamanan (ringkas)

| Kebutuhan | Penerapan |
|---|---|
| Kerahasiaan | AES-256-GCM, RSA-2048-OAEP |
| Integritas | Tag autentikasi GCM; data diubah → ditolak |
| Ketahanan password | PBKDF2-SHA256 600k iterasi + salt acak (rekomendasi OWASP 2023) |
| Keunikan ciphertext | Salt & nonce acak dari `os.urandom` setiap enkripsi |
| Kunci privat | Opsional dienkripsi passphrase (BestAvailableEncryption) |

## 8. Jadwal (usulan, 4 minggu)

| Minggu | Target |
|---|---|
| 1 | Setup proyek, cipher klasik + test |
| 2 | AES teks & file + test |
| 3 | RSA + test, UI Streamlit seluruh tab |
| 4 | Uji manual, README, laporan & slide presentasi |

## 9. Risiko

| Risiko | Mitigasi |
|---|---|
| Laptop demo tidak ada Python | README berisi langkah instalasi; siapkan video demo cadangan |
| Lupa password saat demo | Siapkan skenario demo tertulis dengan password contoh |
| File besar membuat UI lambat | Batas 50 MB |

## 10. Diserahkan ke Pembangun
- Gaya tampilan, ikon, teks penjelasan algoritma (selama akurat).
- Tata letak detail tiap tab, mengikuti sketsa F5.
