from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "kriptolab" / "app.py")


def test_app_loads_without_error():
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert not at.exception
    assert len(at.tabs) == 4


def test_caesar_flow():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.text_area(key="caesar_text").input("Hello, World!")
    at.number_input(key="caesar_shift").set_value(3)
    at.button(key="caesar_btn").click().run()
    assert not at.exception
    assert at.code[0].value == "Khoor, Zruog!"


def test_vigenere_bad_key_shows_error():
    at = AppTest.from_file(APP, default_timeout=30).run()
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
    assert not at.exception
    assert "Password salah atau data rusak" in at.error[0].value


def test_aes_text_roundtrip_via_ui():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.text_area(key="aes_text").input("rahasia negara")
    at.text_input(key="aes_pw").input("pw")
    at.button(key="aes_text_btn").click().run()
    token = at.code[0].value
    at.radio(key="aes_text_mode").set_value("Dekripsi")
    at.text_area(key="aes_text").input(token)
    at.button(key="aes_text_btn").click().run()
    assert not at.exception
    assert at.code[0].value == "rahasia negara"


def test_rsa_private_key_visible_after_generate():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.button(key="rsa_gen_btn").click().run()
    assert not at.exception
    assert any("BEGIN PRIVATE KEY" in c.value for c in at.code)
