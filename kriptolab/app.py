"""KriptoLab — UI Streamlit. Jalankan: streamlit run kriptolab/app.py"""

import sys
from pathlib import Path

# `streamlit run kriptolab/app.py` hanya menaruh folder kriptolab/ di sys.path.
_ROOT = str(Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import streamlit as st  # noqa: E402

from kriptolab.core import aes_tool, classic, rsa_tool  # noqa: E402
from kriptolab.core.errors import CryptoAppError  # noqa: E402

MODES = ["Enkripsi", "Dekripsi"]


def _show_steps(steps: list[classic.Step]) -> None:
    with st.expander("Lihat langkah-langkah"):
        if steps:
            st.dataframe(
                [
                    {"Huruf": s.source, "Kunci": s.key or "-", "Geser": s.shift, "Hasil": s.result}
                    for s in steps
                ],
                hide_index=True,
            )
        else:
            st.caption("Tidak ada huruf A–Z yang diproses.")


def render_caesar() -> None:
    mode = st.radio("Mode", MODES, key="caesar_mode", horizontal=True)
    text = st.text_area("Teks", key="caesar_text")
    shift = st.number_input("Shift", value=3, step=1, key="caesar_shift")
    if st.button("Proses", key="caesar_btn"):
        decrypt = mode == "Dekripsi"
        shift = int(shift)
        result = classic.caesar_decrypt(text, shift) if decrypt else classic.caesar_encrypt(text, shift)
        st.code(result, language=None)
        _show_steps(classic.caesar_steps(text, shift, decrypt=decrypt))
    with st.expander("Tentang algoritma ini"):
        st.markdown(
            "Caesar cipher menggeser setiap huruf sejauh *k* posisi dalam alfabet. "
            "Dekripsi menggeser ke arah sebaliknya. Huruf selain A–Z tidak diubah.\n\n"
            "**Kelemahan:** hanya ada 26 kemungkinan kunci, sehingga bisa dipecahkan "
            "dengan mencoba semuanya (brute force) atau dengan analisis frekuensi huruf."
        )


def render_vigenere() -> None:
    mode = st.radio("Mode", MODES, key="vig_mode", horizontal=True)
    text = st.text_area("Teks", key="vig_text")
    key = st.text_input("Kunci (huruf)", key="vig_key")
    if st.button("Proses", key="vig_btn"):
        decrypt = mode == "Dekripsi"
        try:
            fn = classic.vigenere_decrypt if decrypt else classic.vigenere_encrypt
            result = fn(text, key)
            steps = classic.vigenere_steps(text, key, decrypt=decrypt)
        except CryptoAppError as e:
            st.error(str(e))
        else:
            st.code(result, language=None)
            _show_steps(steps)
    with st.expander("Tentang algoritma ini"):
        st.markdown(
            "Vigenère memakai kata kunci: setiap huruf teks digeser sesuai huruf kunci "
            "yang berulang (A=0, B=1, …). Ini cipher polialfabetik, sehingga satu huruf "
            "bisa menjadi huruf berbeda.\n\n"
            "**Kelemahan:** kunci yang berulang bisa ditemukan panjangnya dengan uji "
            "Kasiski/Friedman, lalu tiap posisi dipecahkan seperti Caesar."
        )


def render_aes() -> None:
    st.subheader("Teks")
    mode = st.radio("Mode", MODES, key="aes_text_mode", horizontal=True)
    text = st.text_area("Teks / ciphertext Base64", key="aes_text")
    password = st.text_input("Password", type="password", key="aes_pw")
    if st.button("Proses teks", key="aes_text_btn"):
        try:
            if mode == "Dekripsi":
                result = aes_tool.decrypt_text(text, password)
            else:
                result = aes_tool.encrypt_text(text, password)
        except CryptoAppError as e:
            st.error(str(e))
        else:
            st.code(result, language=None)

    st.divider()
    st.subheader("File (maks. 50 MB)")
    file_mode = st.radio("Mode", MODES, key="aes_file_mode", horizontal=True)
    upload = st.file_uploader("Pilih file", key="aes_file")
    file_pw = st.text_input("Password", type="password", key="aes_file_pw")
    if st.button("Proses file", key="aes_file_btn"):
        if upload is None:
            st.error("Pilih file terlebih dahulu")
        else:
            try:
                data = upload.getvalue()
                if file_mode == "Dekripsi":
                    out = aes_tool.decrypt_bytes(data, file_pw)
                    name = aes_tool.decrypted_filename(upload.name)
                else:
                    out = aes_tool.encrypt_bytes(data, file_pw)
                    name = aes_tool.encrypted_filename(upload.name)
            except CryptoAppError as e:
                st.error(str(e))
            else:
                st.success(f"Berhasil: {name} ({len(out):,} byte)")
                st.download_button("Unduh hasil", out, file_name=name, key="aes_file_dl")

    with st.expander("Tentang algoritma ini"):
        st.markdown(
            "AES-256-GCM adalah standar enkripsi simetris modern. Kunci 256-bit diturunkan "
            "dari password dengan PBKDF2-HMAC-SHA256 (600.000 iterasi) dan salt acak, "
            "sehingga menebak password jadi sangat lambat. Mode GCM juga menghasilkan tag "
            "autentikasi: kalau password salah atau data diubah sedikit saja, dekripsi ditolak.\n\n"
            "**Kelemahan:** keamanannya bergantung pada kekuatan password."
        )


def render_rsa() -> None:
    st.subheader("1. Buat pasangan kunci")
    gen_pass = st.text_input(
        "Passphrase kunci privat (opsional)", type="password", key="rsa_gen_pass"
    )
    if st.button("Buat Pasangan Kunci", key="rsa_gen_btn"):
        st.session_state["rsa_keys"] = rsa_tool.generate_keypair(gen_pass or None)
    if "rsa_keys" in st.session_state:
        priv, pub = st.session_state["rsa_keys"]
        st.code(pub.decode("ascii"), language=None)
        c1, c2 = st.columns(2)
        c1.download_button("Unduh public_key.pem", pub, file_name="public_key.pem", key="rsa_dl_pub")
        c2.download_button(
            "Unduh private_key.pem", priv, file_name="private_key.pem", key="rsa_dl_priv"
        )
        with st.expander("Lihat kunci privat"):
            st.code(priv.decode("ascii"), language=None)
        st.caption("Jaga kunci privat. Jangan dibagikan.")

    st.subheader("2. Enkripsi (pakai kunci publik)")
    pub_text = st.text_area("Kunci publik (PEM)", key="rsa_pub")
    msg = st.text_area(f"Pesan (maks. {rsa_tool.MAX_PLAINTEXT_BYTES} byte)", key="rsa_msg")
    if st.button("Enkripsi", key="rsa_enc_btn"):
        try:
            st.code(rsa_tool.rsa_encrypt(pub_text.encode("utf-8"), msg), language=None)
        except CryptoAppError as e:
            st.error(str(e))

    st.subheader("3. Dekripsi (pakai kunci privat)")
    priv_text = st.text_area("Kunci privat (PEM)", key="rsa_priv")
    token = st.text_area("Ciphertext Base64", key="rsa_token")
    dec_pass = st.text_input("Passphrase (jika ada)", type="password", key="rsa_dec_pass")
    if st.button("Dekripsi", key="rsa_dec_btn"):
        try:
            st.code(
                rsa_tool.rsa_decrypt(priv_text.encode("utf-8"), token, dec_pass or None),
                language=None,
            )
        except CryptoAppError as e:
            st.error(str(e))

    with st.expander("Tentang algoritma ini"):
        st.markdown(
            "RSA adalah enkripsi asimetris: kunci publik untuk mengenkripsi, kunci privat "
            "untuk mendekripsi. Keamanannya bersandar pada sulitnya memfaktorkan bilangan "
            "besar. Padding OAEP membuat ciphertext acak dan mencegah serangan pada RSA polos.\n\n"
            "**Kelemahan:** lambat dan hanya untuk data kecil (maks. 190 byte untuk RSA-2048), "
            "sehingga dalam praktik dipakai untuk mengenkripsi kunci AES, bukan data besar."
        )


def main() -> None:
    st.set_page_config(page_title="KriptoLab", page_icon="🔐")
    st.title("🔐 KriptoLab")
    st.caption("Aplikasi enkripsi & dekripsi — Proyek Keamanan Komputer")
    tabs = st.tabs(["Caesar", "Vigenère", "AES (Teks & File)", "RSA"])
    renderers = (render_caesar, render_vigenere, render_aes, render_rsa)
    for tab, render in zip(tabs, renderers):
        with tab:
            render()


main()
