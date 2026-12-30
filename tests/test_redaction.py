"""Tests for text_redact.redaction."""

from __future__ import annotations

import base64
import json
import random
import time

import pytest

from text_redact import KINDS, PLACEHOLDER, redact, redact_id, redact_text_fields


def _make_jwt() -> str:
    """Build a fake JWT from parts at run time. The header and payload are not secrets."""
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(json.dumps({"sub": "sample-user", "n": 1}).encode()).rstrip(b"=").decode()
    signature = "c2lnbmF0dXJl"
    return ".".join(["eyJ" + header[3:], payload, signature])


def _iban_check_digits(country: str, bban: str) -> str:
    """Compute the two IBAN check digits by mod-97."""
    rearranged = bban + country + "00"
    digits = "".join(str(int(ch, 36)) for ch in rearranged)
    check = 98 - (int(digits) % 97)
    return f"{country}{check:02d}{bban}"


def _luhn_complete(prefix: str) -> str:
    """Add the last digit so that the number passes the Luhn check."""
    for digit in "0123456789":
        candidate = prefix + digit
        total = 0
        for index, char in enumerate(reversed(candidate)):
            value = int(char)
            if index % 2 == 1:
                value *= 2
                if value > 9:
                    value -= 9
            total += value
        if total % 10 == 0:
            return candidate
    raise AssertionError("no Luhn digit found")


def _make_iban() -> str:
    return _iban_check_digits("DE", "500105175001234567")


def _make_card(separator: str = " ") -> str:
    digits = _luhn_complete("411111111111111")
    return separator.join(digits[i : i + 4] for i in range(0, len(digits), 4))


def test_jwt_is_redacted():
    token = _make_jwt()
    text = f"Authorization: Bearer {token} end"
    out, counts = redact(text)
    assert token not in out
    assert out == "Authorization: Bearer [REDACTED:jwt] end"
    assert counts["jwt"] == 1


def test_password_assignments_are_redacted():
    for key in ("password", "passwd", "pwd", "пароль"):
        text = f"{key}=hunter2secret"
        out, counts = redact(text)
        assert "hunter2secret" not in out, key
        assert out == f"{key}=[REDACTED:password]", key
        assert counts["password"] == 1, key
    out, counts = redact('"password": "quoted secret" next')
    assert out == '"password": [REDACTED:password] next'
    assert counts["password"] == 1


def test_valid_iban_is_redacted():
    iban = _make_iban()
    spaced = " ".join(iban[i : i + 4] for i in range(0, len(iban), 4))
    for sample in (iban, spaced):
        out, counts = redact(f"Pay to {sample} now")
        assert sample not in out
        assert out == "Pay to [REDACTED:iban] now"
        assert counts["iban"] == 1


def test_iban_with_wrong_check_digits_is_not_redacted():
    bad = _make_iban()
    bad = bad[:2] + ("00" if bad[2:4] != "00" else "01") + bad[4:]
    out, counts = redact(f"Code {bad} stays")
    assert bad in out
    assert counts["iban"] == 0


def test_card_numbers_are_redacted():
    for separator in (" ", "-", ""):
        card = _make_card(separator)
        out, counts = redact(f"Card {card} charged")
        assert card not in out
        assert out == "Card [REDACTED:card] charged"
        assert counts["card"] == 1


def test_number_that_fails_luhn_is_not_a_card():
    good = _make_card("")
    bad = good[:-1] + str((int(good[-1]) + 1) % 10)
    out, counts = redact(f"Ref {bad} stays")
    assert bad in out
    assert counts["card"] == 0


def test_phone_numbers_and_dates_are_not_hit():
    samples = (
        "+7 916 000 00 00",
        "+1 (555) 010-0100",
        "2026-12-30",
        "30.12.2026",
        "2026-12-30T10:00:00Z",
        "12/30/2026 10:00",
        "call 5551234567 at 10:00",
    )
    for sample in samples:
        out, counts = redact(f"Note: {sample}.")
        assert out == f"Note: {sample}.", sample
        assert sum(counts.values()) == 0, sample


def test_counts_add_up_and_clean_text_stays_equal():
    text = f"t {_make_jwt()} p pwd=a1 b {_make_iban()} c {_make_card('')}"
    out, counts = redact(text)
    assert {kind: n for kind, n in counts.items() if n} == {"jwt": 1, "password": 1, "iban": 1, "card": 1}
    assert out.count("[REDACTED:") == 4
    clean, zero = redact("plain text without secrets")
    assert clean == "plain text without secrets"
    assert sum(zero.values()) == 0


def test_password_key_inside_longer_key_name_is_redacted():
    out, counts = redact("DB_PASSWORD=hiddenvalue next")
    assert "hiddenvalue" not in out
    assert out == "DB_PASSWORD=[REDACTED:password] next"
    assert counts["password"] == 1


def test_password_value_up_to_white_space():
    for text, expected in (
        ("password=ab,cd;ef next", "password=[REDACTED:password] next"),
        ('password="abc next', "password=[REDACTED:password] next"),
    ):
        out, counts = redact(text)
        assert out == expected, text
        assert counts["password"] == 1


def test_card_followed_by_date_keeps_the_date():
    card = _make_card(" ")
    out, counts = redact(f"{card} 12/27")
    assert out == "[REDACTED:card] 12/27"
    assert counts["card"] == 1


def test_two_phone_numbers_in_one_line_are_not_hit():
    line = "Call +7 916 000 00 00 or +7 916 000 00 01; also 5551234567 and 5551234568."
    out, counts = redact(line)
    assert out == line
    assert sum(counts.values()) == 0


def test_two_russian_phone_numbers_in_a_row_are_not_a_card():
    # Invented numbers. The digits from "45" to "21" pass the Luhn check as one run.
    text = "8 916 123 45 67 8 903 765 43 21"
    out, counts = redact(text)
    assert out == text
    assert counts["card"] == 0


def test_iban_case_and_separators():
    iban = _make_iban()
    plain = "DE58500105175001234567"
    assert iban == plain
    spaced = " ".join(plain[i : i + 4] for i in range(0, len(plain), 4))
    nb = " ".join(plain[i : i + 4] for i in range(0, len(plain), 4)).replace(" ", "\u00a0")
    nnb = " ".join(plain[i : i + 4] for i in range(0, len(plain), 4)).replace(" ", "\u202f")
    thin = " ".join(plain[i : i + 4] for i in range(0, len(plain), 4)).replace(" ", "\u2009")
    hyphens = "-".join(plain[i : i + 4] for i in range(0, len(plain), 4))
    dash = "\u2013".join(plain[i : i + 4] for i in range(0, len(plain), 4))
    lines = "\n".join(plain[i : i + 4] for i in range(0, len(plain), 4))
    samples = [
        "de89 3704 0044 0532 0130 00",
        "DE89-3704-0044-0532-0130-00",
        "de89\u00a03704\u00a00044\u00a00532\u00a00130\u00a000",
        "DE89\n3704\n0044\n0532\n0130\n00",
        "DE89 3704 0044 0532 0130 00 lowercase words after",
        iban.lower(),
        f"{plain[:2].lower()}{plain[2:]}",
        spaced,
        nb,
        nnb,
        thin,
        hyphens,
        dash,
        lines,
        f"{spaced} and some lowercase words after",
        f"{plain} lowercase words after",
    ]
    for sample in samples:
        out, counts = redact(f"Pay to {sample} now")
        assert "5001051750012345" not in out.replace(" ", "").replace("-", ""), sample
        assert counts["iban"] == 1, sample
        assert "[REDACTED:iban]" in out, sample
    out, _ = redact(f"Pay to {spaced} and some lowercase words after")
    assert out == "Pay to [REDACTED:iban] and some lowercase words after"


def test_card_separators_and_borders():
    digits = _luhn_complete("411111111111111")
    spaced = " ".join(digits[i : i + 4] for i in range(0, len(digits), 4))
    for sample in (
        f"order-{digits}",
        f"card_{digits}",
        f"+{digits}",
        f"{spaced}-ok",
        "order-4111111111111111",
        "card_4111111111111111",
        "+4111111111111111",
        "4111 1111 1111 1111-ok",
        "order-" + "\u00a0".join(digits[i : i + 4] for i in range(0, len(digits), 4)),
        "card\u2014" + "\u2013".join(digits[i : i + 4] for i in range(0, len(digits), 4)),
    ):
        out, counts = redact(sample)
        assert digits not in out, sample
        assert counts["card"] == 1, sample
        assert "[REDACTED:card]" in out, sample


def test_password_keys_and_spoken_separators():
    for text, key in (
        ("the password is hunter2secret", "password"),
        ("my password is hunter2", "password"),
        ("passwords: hunter2", "passwords"),
        ("Password - hunter2", "Password"),
        ("passwd was hunter2", "passwd"),
        ("pwd это hunter2", "pwd"),
        ("passphrase такой hunter2", "passphrase"),
        ("пароль это qwerty1", "пароль"),
        ("пароль \u2014 qwerty1", "пароль"),
        ("пароли: qwerty1", "пароли"),
        ("пароля = qwerty1", "пароля"),
        ("паролем - qwerty1", "паролем"),
    ):
        out, counts = redact(text)
        assert "hunter2" not in out and "qwerty1" not in out, text
        assert "[REDACTED:password]" in out, text
        assert counts["password"] == 1, text
        assert key in out, text
    out, counts = redact("password is required")
    assert out == "password is [REDACTED:password]"
    assert counts["password"] == 1


@pytest.mark.parametrize("value", ["hunter2", '"hunter2"', "'hunter2'", '"hunter2 tail"', r'"hun\"hunter2 tail"'])
@pytest.mark.parametrize(
    "prefix",
    [
        # Operators of one, two and three characters.
        *[f"password{op}" for op in (":", "=", ":=", "==", "===", "=>", "?=", "+=", "!=")],
        *[f"password {op} " for op in (":", "=", ":=", "==", "===", "=>", "?=", "+=", "!=")],
        "DB_PASSWORD := ",
        '"password" => ',
        # A type name between the key and the value.
        "password: str = ",
        "const password: string = ",
        # A YAML block value.
        "password: |\n  ",
        "password: >-\r\n  ",
        # A spoken link word with ":", "=" or a dash after it.
        "the password is: ",
        "password is:",
        "password was : ",
        "password is - ",
        "пароль это: ",
        "пароль такой \u2014 ",
    ],
)
def test_password_separator_is_taken_in_full(prefix, value):
    out, counts = redact(f"{prefix}{value}\nnext line")
    assert out == f"{prefix}[REDACTED:password]\nnext line"
    assert counts["password"] == 1
    twice, counts2 = redact(out)
    assert twice == out and sum(counts2.values()) == 0


def test_password_in_json_with_escaped_quotes():
    out, counts = redact(r'{"password": "hunter2\".secret", "user": "bob"}')
    assert out == '{"password": [REDACTED:password], "user": "bob"}'
    assert counts["password"] == 1
    # A JSON document inside a JSON string.
    out, counts = redact(r'{"body": "{\"password\": \"hunter2\"}"}')
    assert "hunter2" not in out
    assert counts["password"] == 1


def test_password_value_only_skipped_when_it_is_our_whole_marker():
    out, counts = redact("password: [REDACTED:x]hunter2")
    assert "hunter2" not in out
    assert counts["password"] == 1
    out, counts = redact("password: [REDACTED:password] ok")
    assert out == "password: [REDACTED:password] ok"
    assert counts["password"] == 0


def test_redact_is_idempotent_on_sample_texts():
    jwt = _make_jwt()
    iban = _make_iban()
    card = _make_card(" ")
    samples = [
        f"Bearer {jwt}",
        f"password=abc {jwt}",
        "the password is hunter2secret and pwd: x",
        f"IBAN {iban.lower()} card {card}",
        "password: [REDACTED:x]hunter2",
        "no secrets at all",
        "password is required",
        f"DB_PASSWORD=abc; пароль \u2014 qwerty1; {iban} 12/27",
    ]
    for sample in samples:
        once, _ = redact(sample)
        twice, counts = redact(once)
        assert twice == once, sample
        assert sum(counts.values()) == 0, (sample, once)


def test_redact_id_skips_cards_only():
    jwt = _make_jwt()
    iban = _make_iban()
    card = _luhn_complete("411111111111111")
    text = f"id {jwt} pwd=abc {iban} {card}"
    out, counts = redact_id(text)
    assert jwt not in out and "abc" not in out and iban not in out
    assert card in out
    assert counts["card"] == 0
    assert counts["jwt"] == 1 and counts["password"] == 1 and counts["iban"] == 1


def test_two_ibans_in_one_run_are_both_masked():
    for text in (
        "DE89 3704 0044 0532 0130 00 GB82 WEST 1234 5698 7654 32",
        "DE89 3704 0044 0532 0130 00\nGB82 WEST 1234 5698 7654 32",
    ):
        out, counts = redact(text)
        assert "3704" not in out and "1234" not in out, text
        assert counts["iban"] == 2, text
        assert out.count("[REDACTED:iban]") == 2, text


def test_failed_iban_head_before_a_valid_iban():
    out, counts = redact("ab12 de89 3704 0044 0532 0130 00")
    assert "3704" not in out
    assert counts["iban"] == 1
    assert out.endswith("[REDACTED:iban]")


def test_long_text_without_punctuation_is_fast():
    text = "ab12 " + "word " * 50000
    started = time.monotonic()
    out, counts = redact(text)
    elapsed = time.monotonic() - started
    assert out == text
    assert counts["iban"] == 0
    assert elapsed < 2.0, elapsed


def test_text_around_failed_iban_heads_is_not_lost():
    text = "ab12 one, cd34 two de89 3704 0044 0532 0130 00 three ef56 four"
    out, counts = redact(text)
    assert out == "ab12 one, cd34 two [REDACTED:iban] three ef56 four"
    assert counts["iban"] == 1


# -- New kinds. Fake secrets are built by string concatenation. ----------------


def _fake_api_keys() -> list[str]:
    return [
        "ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
        *("gh" + letter + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" for letter in "ousr"),
        "github_pat" + "_" + "11ABCDEFG0abcdefghij_klmnopqrstuvwxyz0123456789",
        "sk" + "-" + "proj" + "-abcdefghijklmnopqrstuvwxyz0123",
        "AKIA" + "IOSFODNN7EXAMPLE",
        "xoxb" + "-" + "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx",
    ]


def _fake_private_key(body: str = "MIIEowIBAAKCAQEA") -> str:
    # gitleaks:allow
    return "-----BEGIN " + "RSA " + "PRIVATE KEY-----\n" + body + "\n-----END " + "RSA " + "PRIVATE KEY-----"


def _fake_private_key_unterminated(body: str = "MIIEowIBAAKCAQEA") -> str:
    # gitleaks:allow
    return "-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----\n" + body


def _fake_telegram_token() -> str:
    return "123456789" + ":" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawX"


def _fake_bearer() -> str:
    return "abcDEF123" + "456." + "ghiJKL789"


def test_api_key_patterns_are_redacted():
    for key in _fake_api_keys():
        out, counts = redact(f"key {key} end")
        assert key not in out, key
        assert out == "key [REDACTED:api_key] end", key
        assert counts["api_key"] == 1, key


def test_private_key_block_is_redacted():
    block = _fake_private_key()
    out, counts = redact(f"before\n{block}\nafter")
    assert "MIIEowIBAAKCAQEA" not in out
    assert "PRIVATE KEY" not in out
    assert out == "before\n[REDACTED:private_key]\nafter"
    assert counts["private_key"] == 1
    twice, counts2 = redact(out)
    assert twice == out and sum(counts2.values()) == 0


def test_pgp_private_key_block_is_redacted():
    # gitleaks:allow
    block = (
        "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\n" + "lQOYBGfakebody\n" + "-----END " + "PGP PRIVATE KEY BLOCK-----"
    )
    out, counts = redact(f"before\n{block}\nafter")
    assert "fakebody" not in out
    assert out == "before\n[REDACTED:private_key]\nafter"
    assert counts["private_key"] == 1
    twice, counts2 = redact(out)
    assert twice == out and sum(counts2.values()) == 0


@pytest.mark.parametrize(
    ("name", "left", "right"),
    [
        ("SSH2 ENCRYPTED ", "---- ", " ----"),
        ("SSH2 ENCRYPTED ", "-----", "-----"),
        ("X9.42 DH ", "-----", "-----"),
    ],
)
def test_private_key_names_with_digits_are_redacted(name, left, right):
    kind = name + "PRIVATE KEY"
    out, counts = redact(f"before\n{left}BEGIN {kind}{right}\nfakebody\n{left}END {kind}{right}\nafter")
    assert out == "before\n[REDACTED:private_key]\nafter"
    assert counts["private_key"] == 1


def test_unterminated_private_key_block_goes_to_the_end():
    block = _fake_private_key_unterminated()
    out, counts = redact(f"before\n{block}\nrest of the text")
    assert out == "before\n[REDACTED:private_key]"
    assert counts["private_key"] == 1


def test_bearer_header_is_redacted():
    token = _fake_bearer()
    for text, expected in (
        (f"Authorization: Bearer {token}", "Authorization: Bearer [REDACTED:bearer]"),
        (f'Authorization: "Bearer {token}"', 'Authorization: "Bearer [REDACTED:bearer]"'),
        (f"authorization=Basic {token}", "authorization=Basic [REDACTED:bearer]"),
        (f"send Bearer {token} now", "send Bearer [REDACTED:bearer] now"),
        # The Authorization header form masks each value, also a short one with no digit.
        ("Authorization: Bearer abcdefgh", "Authorization: Bearer [REDACTED:bearer]"),
        ("Authorization: Token required", "Authorization: Token [REDACTED:bearer]"),
    ):
        out, counts = redact(text)
        assert token not in out, text
        assert out == expected, text
        assert counts["bearer"] == 1, text
        twice, counts2 = redact(out)
        assert twice == out and sum(counts2.values()) == 0, text


def test_bare_bearer_limit():
    # Bare form: a hit needs a digit in the value or 20 or more characters.
    for text in (
        "The bearer instrument was signed",
        "bearer certificates are fine",
        "bearer authentication is simple",
        "send Bearer abcdefgh now",
        "the bearer of this letter is the bank",
    ):
        out, counts = redact(text)
        assert out == text, text
        assert counts["bearer"] == 0, text
    # The Authorization header form still masks each value, also a short one.
    out, counts = redact("token authorization: token required")
    assert out == "token authorization: token [REDACTED:bearer]"
    assert counts["bearer"] == 1
    long_value = "abcdefghij" + "klmnopqrst"
    for text, expected in (
        ("send Bearer tok12345 now", "send Bearer [REDACTED:bearer] now"),
        (f"send Bearer {long_value} now", "send Bearer [REDACTED:bearer] now"),
    ):
        out, counts = redact(text)
        assert out == expected, text
        assert counts["bearer"] == 1, text
        twice, counts2 = redact(out)
        assert twice == out and sum(counts2.values()) == 0, text


def test_bearer_value_with_colon_leaves_no_tail():
    telegram = _fake_telegram_token()
    pair = "user12345" + ":" + "secretpass123456"
    url = "https://user:" + "p1ssw!rd" + "@host"
    for text, expected in (
        (f"Bearer {telegram}", "Bearer [REDACTED:telegram_token]"),
        (f"Authorization: Bearer {telegram}", "Authorization: Bearer [REDACTED:bearer]"),
        (f"password: Bearer {telegram} end", "password: [REDACTED:password] end"),
        (f"Bearer {pair} end", "Bearer [REDACTED:bearer] end"),
        (f"password: Bearer {pair}", "password: [REDACTED:password]"),
        (f"Bearer {url}", "Bearer https://[REDACTED:url_userinfo]@host"),
        (f"password: Bearer {url}", "password: [REDACTED:password]"),
        ("the bearer certificates: see below", "the bearer certificates: see below"),
    ):
        out, _counts = redact(text)
        assert out == expected, text
        twice, counts2 = redact(out)
        assert twice == out and sum(counts2.values()) == 0, text


def test_text_after_a_marker_stays_on_the_second_pass():
    pw = "[REDACTED:password]"
    for text, expected, hits in (
        ('{"password": "hunter2", "user": "bob"}', '{"password": ' + pw + ', "user": "bob"}', 1),
        ('{"password":"hunter2","user":"bob"}', '{"password":' + pw + ',"user":"bob"}', 1),
        ('{"password": "hunter2"}', '{"password": ' + pw + "}", 1),
        ('password: "hunter2";', "password: " + pw + ";", 1),
        ('password: "hunter2"tail.', "password: " + pw + ".", 1),
        # A marker does not hide a new secret after it.
        ("password:" + pw + ",password:new1", "password:" + pw + ",password:" + pw, 1),
        ("password: Bearer abc1234", "password: " + pw, 1),
        # A user that is an e-mail address, and more than one "@".
        ("https://bob@mail.example:pw1@host/x", "https://[REDACTED:url_userinfo]@host/x", 1),
        ("https://token@@host", "https://[REDACTED:url_userinfo]@host", 1),
        ("https://token@host?a:b@c", "https://[REDACTED:url_userinfo]@host?a:b@c", 1),
        # The card marker makes a word boundary before "bearer".
        ("4111 1111 1111 1111bearer abc12345", "[REDACTED:card]bearer [REDACTED:bearer]", 2),
    ):
        out, counts = redact(text)
        assert out == expected, text
        assert sum(counts.values()) == hits, text
        twice, counts2 = redact(out)
        assert twice == out and sum(counts2.values()) == 0, text


def test_second_pass_is_empty_for_random_mixes():
    parts = (
        *("password", '"password"', "pwd", ":", "=", ": ", " is ", " - ", '"', "'", '"x1"', "'hunter2'"),
        *("Bearer ", "Authorization: ", "Basic ", "https://u:p@h/x", "https://", "user:pw@", "@", "?", "#", "/"),
        *("DE89 3704 0044 0532 0130 00", "4111 1111 1111 1111", ",", ";", "}", "]", ".", "!", " ", "\n"),
        *("abc", "abc12345", "7", "-", "_", "[REDACTED:password]", "[REDACTED:jwt]"),
    )
    rng = random.Random(7)
    for _ in range(20_000):
        text = "".join(rng.choice(parts) for _ in range(rng.randint(2, 8)))
        out, _counts = redact(text)
        twice, counts2 = redact(out)
        assert twice == out and sum(counts2.values()) == 0, text


def test_telegram_token_is_redacted():
    token = _fake_telegram_token()
    out, counts = redact(f"bot {token} works")
    assert token not in out
    assert out == "bot [REDACTED:telegram_token] works"
    assert counts["telegram_token"] == 1


def test_url_userinfo_is_redacted():
    for text, expected in (
        ("postgres://user:secret@db.example.com/app", "postgres://[REDACTED:url_userinfo]@db.example.com/app"),
        ("see https://alice:hunter2@example.org/path now", "see https://[REDACTED:url_userinfo]@example.org/path now"),
        ("s3://key:value@bucket/x", "s3://[REDACTED:url_userinfo]@bucket/x"),
        # Userinfo without ":" is a hit too.
        ("ssh://git@github.com/x", "ssh://[REDACTED:url_userinfo]@github.com/x"),
        ("https://TOKEN@host/x", "https://[REDACTED:url_userinfo]@host/x"),
        # A password with "@": take the last "@" before "/".
        ("postgres://user:p@ss1@host/db", "postgres://[REDACTED:url_userinfo]@host/db"),
        ("mongodb+srv://u:p@ss@h", "mongodb+srv://[REDACTED:url_userinfo]@h"),
        # An empty user with a password.
        ("https://:pw@host/x", "https://[REDACTED:url_userinfo]@host/x"),
    ):
        out, counts = redact(text)
        assert "secret" not in out and "hunter2" not in out and "value" not in out, text
        assert "p@ss" not in out and "TOKEN" not in out and "pw" not in out, text
        assert out == expected, text
        assert counts["url_userinfo"] == 1, text
        twice, counts2 = redact(out)
        assert twice == out and sum(counts2.values()) == 0, text


def test_url_without_userinfo_is_unchanged():
    for text in (
        "https://example.com?email=a@b.com",
        "https://example.com#x@y",
        "see https://medium.com/@user",
        "mail to a@b.com",
        "open https://example.com/a/b?x=1#frag",
    ):
        out, counts = redact(text)
        assert out == text, text
        assert sum(counts.values()) == 0, text


@pytest.mark.parametrize(
    "prose",
    [
        "Normal prose about an API, a key and a secret in a sentence.",
        "diff 927ec97a1b2c3d4e5f60718293a4b5c6d7e8f901 fixed it",
        "id 123e4567-e89b-12d3-a456-426614174000 is a UUID",
        "https://example.com/very/long/url/slug/with-many-words-and-numbers-1234567890-and-more-words-here",
        "the password policy says a password must be long",
        "Bearer token words are common prose here",
        "a token: this text is fine",
        "-----BEGIN a certificate----- not a private key",
        "the BEGIN of the show",
        "12:3456789 is a time",
        "mail user@example.com and www.example.com",
        "Authorization code flow is documented; Bearer",
    ],
)
def test_prose_and_common_values_are_not_hit(prose):
    out, counts = redact(prose)
    assert out == prose
    assert sum(counts.values()) == 0, counts


def test_password_bearer_value_is_redacted():
    token = _fake_bearer()
    for text in (f"password: Bearer {token}", f"pwd=Bearer {token} next", f"passwd was bearer {token}"):
        out, counts = redact(text)
        assert token not in out, text
        assert "[REDACTED:password]" in out, text
        assert counts["password"] == 1, text
        # The bare bearer pass does not count the token again.
        assert counts["bearer"] == 0, text
        twice, counts2 = redact(out)
        assert twice == out and sum(counts2.values()) == 0, text


def test_second_pass_changes_nothing_and_counts_nothing():
    sample = "\n".join(
        [
            f"jwt {_make_jwt()}",
            "password=hunter2secret",
            f"password: Bearer {_fake_bearer()}",
            f"iban {_make_iban()}",
            f"card {_make_card(' ')}",
            *[f"api {key}" for key in _fake_api_keys()],
            _fake_private_key(),
            "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nx\n-----END " + "PGP PRIVATE KEY BLOCK-----",
            f"Authorization: Bearer {_fake_bearer()}",
            "Authorization: Bearer abcdefgh",
            "send Bearer tok12345 now",
            f"bot {_fake_telegram_token()}",
            "postgres://user:secret@db.example.com/app",
            "postgres://user:p@ss1@host/db",
            "https://TOKEN@host/x",
            "https://example.com?email=a@b.com",
            "The bearer instrument was signed",
        ]
    )
    once, counts = redact(sample)
    assert all(counts[kind] >= 1 for kind in KINDS), counts
    twice, counts2 = redact(once)
    assert twice == once
    assert sum(counts2.values()) == 0


def test_redact_text_fields():
    out, totals = redact_text_fields(
        {"a": "password=x1", "b": None, "c": 5, "d": "token ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"}
    )
    assert out["a"] == "password=[REDACTED:password]"
    assert out["b"] is None and out["c"] == 5
    assert totals["password"] == 1 and totals["api_key"] == 1


def test_placeholder_and_kinds():
    assert KINDS == (
        "jwt",
        "password",
        "iban",
        "card",
        "api_key",
        "private_key",
        "bearer",
        "telegram_token",
        "url_userinfo",
    )
    assert PLACEHOLDER.format(kind="jwt") == "[REDACTED:jwt]"


def test_type_error_on_non_string():
    with pytest.raises(TypeError):
        redact(None)  # type: ignore[arg-type]


def test_hostile_strings_are_fast():
    size = 1024 * 1024
    cases = {
        "jwt": "eyJ" * (size // 3),
        "password": "password" + " " * size,
        "password_link_word": "password is" + " " * size,
        "password_operators": "password:=" * (size // 10),
        "password_open_quotes": 'password="\\' * (size // 11),
        "password_escapes": 'password="' + '\\"' * (size // 2),
        "iban": "ab12 " + "word " * (size // 5),
        "iban_heads": "ab12 " * (size // 5),
        "iban_head_spaced": "DE89 3704 " * (size // 10),
        "card": "4111 " * (size // 5),
        "api_key": "sk" + "-" + ("a" * 20 + " ") * (size // 21),
        "private_key": ("-----BEGIN " + "A" * 50) * (size // 61),
        "bearer": "Bearer " + ("a" * 7 + " ") * (size // 8),
        "telegram_token": "1" * size + ":",
        "telegram_token_no_colon": "1" * size,
        "url_userinfo": "http://" + "x" * size,
    }
    assert {kind for kind in cases if kind in KINDS} == set(KINDS)

    def seconds(text: str) -> float:
        started = time.process_time()
        redact(text)
        return time.process_time() - started

    # The test finds quadratic work, not a slow machine. For 8 times the text,
    # linear work takes about 8 times longer and quadratic work 64 times longer.
    for kind, text in cases.items():
        small = min(seconds(text[: size // 8]) for _ in range(3))
        full = seconds(text)
        assert full < 10.0, (kind, full)
        assert full < 24 * small + 0.2, (kind, small, full)
