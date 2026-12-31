"""Redact secrets in text and count each kind.

``redact`` replaces each hit by ``[REDACTED:<kind>]`` and counts the hits.
``redact_id`` is the same without card numbers, for id-like fields.
``redact_text_fields`` applies ``redact`` to each string value of a mapping.

Kinds: ``jwt``, ``password``, ``iban``, ``card``, ``api_key``, ``private_key``,
``bearer``, ``telegram_token``, ``url_userinfo``.
- Password: the key stays. The value becomes the marker. An unquoted value can
  be a Bearer word and a token.
- IBAN and card: the match must pass the mod-97 check or the Luhn check.
- Private key: the full PEM block, PKCS or PGP. An unterminated block goes to the
  end of the text.
- Bearer and url_userinfo: the prefix stays. The value becomes the marker.
  A bare Bearer hit needs a digit in the value or 20 or more characters.
- URL userinfo: the user part can have a password. The password can hold "@".
  The match takes the last "@" before "/", white space, "<" or ">".
- Protected pages (?query, #fragment) and e-mail addresses are not userinfo.
- Separators between groups: one space, U+00A0, U+202F, U+2009, newline,
  hyphen, or one of U+2010 to U+2015.
- A second pass over redacted text changes nothing and counts nothing.
"""

from __future__ import annotations

import re
from typing import Any

PLACEHOLDER = "[REDACTED:{kind}]"

# The signature can be empty (an unsecured JWT: two parts and a final dot).
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])")

# One separator between groups.
_SEP = r"[ \u00a0\u202f\u2009\n\-\u2010-\u2015]"
_SEP_RE = re.compile(_SEP)

# The key stays. The key can be part of a longer key name such as DB_PASSWORD.
# Separator: an assignment or comparison operator (":", "=", ":=", "?=", "==",
# "=>"), a dash with white space around it, or a spoken link word, also with ":"
# or a dash after it. The operator is taken in full. Otherwise its second
# character becomes the "value" and the secret stays. For the same reason a
# string type name ("password: str = ...", "Optional[str]", "str | None") and a
# YAML block sign ("|", ">") are part of the separator. The quote after the key
# can be escaped (JSON in JSON) or curly, and it can come before a link word or
# a dash (the "password" is "x").
# A quoted value ends at its closing quote; an escaped quote does not end it, and
# a doubled quote ("it''s") stays inside. Unquoted or unterminated text goes up
# to the next white space.
_PW_KEY = r"(passphrase|passwords|password|passwd|pwd|паролем|пароля|пароли|пароль)"
_PW_DASH = r"\s+[-\u2010-\u2015]\s+"
_PW_STR = r"(?:str|string|bytes)"
_PW_TYPE = (
    r"(?:" + _PW_STR + r"|optional\[\s*" + _PW_STR + r"\s*\]"
    r"|" + _PW_STR + r"\s*\|\s*none|none\s*\|\s*" + _PW_STR + r")"
)
_PW_SEP = (
    r"((?:\\{0,7}[\"'\u201d\u2019\u00bb])?(?:"
    r"\s*(?::\s*" + _PW_TYPE + r"\s*=|[:?+!]?={1,3}>?|:)\s*"
    r"(?:[|>][+-]?\d?[ \t]*\r?\n\s*)?"
    r"|" + _PW_DASH + r"|\s+(?:is|was|это|такой)(?:\s*[:=]\s*|" + _PW_DASH + r"|\s+)))"
)
# Our own marker is a complete value, so a second pass does not touch the
# punctuation after it. Word characters glued to a closing quote belong to the
# value. A Bearer value needs 8 or more characters or a digit.
# - A straight quoted value takes "\x" as an escape and a doubled quote as one
#   quote. The groups are possessive: an unterminated value is scanned once.
# - An escaped quoted value (JSON in JSON, 1 to 7 backslashes) ends at the same
#   escaped quote. A quote with more backslashes in front of it does not end it.
# - A curly or angle quoted value ends at the matching closing quote. The
#   opening quote cannot be inside, so an unterminated value is not scanned to
#   the end of the text again by each later key.
_PW_VALUE = (
    r"(\[REDACTED:password\](?!\w)"
    r"|\"[^\"\\]*+(?:(?:\\[\s\S]|\"\")[^\"\\]*+)*+\"\w*"
    r"|'[^'\\]*+(?:(?:\\[\s\S]|'')[^'\\]*+)*+'\w*"
    r"|(?P<bs>\\{1,7})(?P<q>[\"'])[\s\S]*?(?<!\\)(?P=bs)(?P=q)\w*"
    r"|\u201c[^\u201c\u201d]*\u201d\w*|\u2018[^\u2018\u2019]*\u2019\w*|\u00ab[^\u00ab\u00bb]*\u00bb\w*"
    r"|bearer\s+(?:[^\s]{8,}|[^\s]{0,6}\d[^\s]*)"
    r"|[^\s]+)"
)
_PASSWORD_RE = re.compile(_PW_KEY + _PW_SEP + _PW_VALUE, re.IGNORECASE)

# A command line option with a space: --password <value>. The key is the full
# option name, so --password-file and --password-stdin do not match. A next
# word that starts with "-" is another option, not a value.
_PASSWORD_OPTION_RE = re.compile(
    r"(?<![\w-])(--(?:password|passwd|pwd|passphrase))([ \t]+)(?!-)" + _PW_VALUE, re.IGNORECASE
)

# A marker of ours, for example [REDACTED:password].
_MARKER_RE = re.compile(r"\[REDACTED:[a-z_]+\]")

# Secret-like tokens: GitHub tokens (personal, OAuth, user, server, refresh),
# GitHub fine-grained PAT, "sk-" key, AWS access key id, Slack token.
_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[abp]-[A-Za-z0-9-]{10,}"
    r")"
)

# PEM private key block, PKCS or PGP. The code finds the END marker, or uses the
# end of the text. The name part is a token, not one character class, so a long
# run of letters cannot cause slow backtracking. The name can hold digits and "."
# (X9.42). SSH2 files use four dashes and a space.
_PEM_NAME = r"(?:(?:[A-Z0-9.]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)"
_PEM_BEGIN_RE = re.compile(r"-{4,5} ?BEGIN " + _PEM_NAME + r" ?-{4,5}")
_PEM_END_RE = re.compile(r"-{4,5} ?END " + _PEM_NAME + r" ?-{4,5}")

# Authorization header with a scheme word, and a bare Bearer word.
# The value group is replaced. No white space run is unbounded in front of a
# group, so a long run cannot cause slow backtracking.
# A bare Bearer hit needs a digit in the value or 20 or more characters; the
# code tests this in _mask_bearer. The value can hold ":", so "user:secret" is
# one value and no tail stays.
_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization[\"']?\s*[=:]\s*[\"']?(?:bearer|basic|token)\s+)([^\s\"',;}]+)"
)
_BEARER_RE = re.compile(r"(?i)(\bbearer\s+)([A-Za-z0-9._~+/=:-]{8,})")

# Telegram bot token: 8 or more digits, ":", 35 token characters.
_TELEGRAM_TOKEN_RE = re.compile(r"(?<!\d)\d{8,}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])")

# URL userinfo: scheme://user:password@ or scheme://token@. The userinfo is
# replaced and the "@" stays.
# - With ":": an optional user, ":", then the password. The password takes the
#   last "@" before "/", white space, "<" or ">". It can hold ":" and "@".
# - Without ":": a user without "/ ? # < > or white space. So "?email=a@b"
#   and "#x@y" are not userinfo.
# - The user can hold "@", for example an e-mail address: user@mail:password@host.
# - Our own marker is complete, so a second pass does not touch the text after it.
# The scheme length is bounded, so a long word cannot cause slow backtracking.
_URL_USERINFO_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]{0,15}://)"
    r"(\[REDACTED:url_userinfo\]|[^\s/:<>?#]*:[^\s/<>]+|[^\s/<>?#]+)"
    r"(@)"
)

# An IBAN head: two letters and two digits, then a separator and one alphanumeric character.
# A head cannot start inside a word. The scan walks forward from each head.
_IBAN_HEAD_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?=" + _SEP + r"?[A-Za-z0-9])")

# A run of 13 or more digits, with optional single separators between digits.
# The borders are only "no digit before" and "no digit after". The regex takes
# the full run. The code tests each window of 13 to 19 digits.
_CARD_RUN_RE = re.compile(r"(?<!\d)\d(?:" + _SEP + r"?\d){12,}(?!\d)")

KINDS = (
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


def _is_marker(value: str) -> bool:
    """Return True when the value is one of our placeholders."""
    return _MARKER_RE.fullmatch(value) is not None


def _luhn_ok(digits: str) -> bool:
    """Return True when the digits pass the Luhn check."""
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _mask_jwt(_match: re.Match[str], counts: dict[str, int]) -> str:
    counts["jwt"] += 1
    return PLACEHOLDER.format(kind="jwt")


def _mask_password(match: re.Match[str], counts: dict[str, int]) -> str:
    value = match.group(3).strip("\"'")
    if _is_marker(value):
        return match.group(0)
    counts["password"] += 1
    return f"{match.group(1)}{match.group(2)}{PLACEHOLDER.format(kind='password')}"


def _mask_api_key(_match: re.Match[str], counts: dict[str, int]) -> str:
    counts["api_key"] += 1
    return PLACEHOLDER.format(kind="api_key")


def _replace_private_keys(text: str, counts: dict[str, int]) -> str:
    """Replace each PEM private key block. An unterminated block goes to the end of the text."""
    out: list[str] = []
    pos = 0
    copied = 0
    while True:
        begin = _PEM_BEGIN_RE.search(text, pos)
        if begin is None:
            break
        end = _PEM_END_RE.search(text, begin.end())
        cut_end = len(text) if end is None else end.end()
        out.append(text[copied : begin.start()])
        out.append(PLACEHOLDER.format(kind="private_key"))
        counts["private_key"] += 1
        copied = cut_end
        if cut_end >= len(text):
            break
        pos = cut_end
    if not out:
        return text
    out.append(text[copied:])
    return "".join(out)


def _mask_auth_header(match: re.Match[str], counts: dict[str, int]) -> str:
    if _is_marker(match.group(2)):
        return match.group(0)
    counts["bearer"] += 1
    return f"{match.group(1)}{PLACEHOLDER.format(kind='bearer')}"


def _mask_bearer(match: re.Match[str], counts: dict[str, int]) -> str:
    value = match.group(2)
    if _is_marker(value):
        return match.group(0)
    # A bare Bearer word is often prose ("bearer certificates"). A hit needs a
    # digit in the value or 20 or more characters.
    if len(value) < 20 and not any(ch.isdigit() for ch in value):
        return match.group(0)
    counts["bearer"] += 1
    return f"{match.group(1)}{PLACEHOLDER.format(kind='bearer')}"


def _mask_telegram_token(_match: re.Match[str], counts: dict[str, int]) -> str:
    counts["telegram_token"] += 1
    return PLACEHOLDER.format(kind="telegram_token")


def _mask_url_userinfo(match: re.Match[str], counts: dict[str, int]) -> str:
    if _is_marker(match.group(2)):
        return match.group(0)
    counts["url_userinfo"] += 1
    return f"{match.group(1)}{PLACEHOLDER.format(kind='url_userinfo')}{match.group(3)}"


# After an IBAN head: a body of groups. A group is a run of ASCII letters and
# digits. Between groups there is one separator or no separator. The code walks
# the groups and stops at 34 alphanumeric characters or at the first other
# character. The body match has a fixed span. 34 single-character groups with a
# separator between them take 67 characters, so 96 characters hold every valid
# match with room to spare.
_IBAN_BODY_RE = re.compile(r"(?:" + _SEP + r")?[A-Za-z0-9]+(?:" + _SEP + r"[A-Za-z0-9]+)*")
_IBAN_RUN_RE = re.compile(r"[A-Za-z0-9]+")
_IBAN_BODY_SPAN = 96

# One ASCII letter or digit to its decimal number (0-9, A=10 to Z=35).
_IBAN_TO_DEC = {ord(str(i)): str(i) for i in range(10)}
_IBAN_TO_DEC.update({ord(chr(65 + i)): str(10 + i) for i in range(26)})
_IBAN_TO_DEC.update({ord(chr(97 + i)): str(10 + i) for i in range(26)})

# mod 97 of 10**n, to move a decimal string left by n digits.
_MOD97_10 = [pow(10, n, 97) for n in range(71)]

# The head goes after the body in the rearranged IBAN: country (A=10 to Z=35,
# upper case) then the 2 check digits as decimal text, each letter as two
# digits. This table holds the two-digit decimal text of each letter, so the
# head remainder is (table[A][B] * 100 + check) % 97.
_IBAN_LETTER_PAIR = tuple(
    tuple((100 * (10 + i) + (10 + j)) for j in range(26)) for i in range(26)
)
# Letter to its index 0 to 25, for upper and lower case.
_IBAN_LETTER_ORD = {chr(65 + i): i for i in range(26)}
_IBAN_LETTER_ORD.update({chr(97 + i): i for i in range(26)})

# The 4 head characters come after the body in the rearranged IBAN. The head
# remainder is below 97*100. The factor places the head after the body.
_IBAN_HEAD_FACTOR = pow(10, 6, 97)

_IBAN_MIN = 15
_IBAN_MAX = 34


def _body_walk(body: str) -> tuple[tuple[int, int], ...]:
    """Return (end offset, mod-97 remainder) for each group end of ``body`` that can be an IBAN end.

    The remainder is of the decimal form of the body prefix up to that group
    end, not counting the 4 head characters. A group end with fewer than
    15 - 4 alphanumeric characters before it cannot be a valid IBAN, and a
    group that takes the count past 34 - 4 is not included. The walk is one pass.
    """
    ends: list[tuple[int, int]] = []
    total = 0
    rem = 0
    for run_match in _IBAN_RUN_RE.finditer(body):
        run = run_match.group(0)
        if total + len(run) > _IBAN_MAX - 4:
            break
        decimal = run.translate(_IBAN_TO_DEC)
        rem = (rem * _MOD97_10[len(decimal)] + int(decimal)) % 97
        total += len(run)
        if total >= _IBAN_MIN - 4:
            ends.append((run_match.end(), rem))
    return tuple(ends)


def _replace_iban(text: str, counts: dict[str, int]) -> str:
    """Replace each valid IBAN. Take the longest group prefix that passes mod-97.

    The mod-97 remainder of the body grows in one walk from the head. Each group
    end is one small step of that walk, not a full check of the whole candidate.
    """
    out: list[str] = []
    pos = 0  # The next search position.
    copied = 0  # The end of the text that is already in the output.
    length = len(text)
    while True:
        match = _IBAN_HEAD_RE.search(text, pos)
        if match is None:
            break
        start = match.start()
        head = text[start : start + 4]
        chosen_end = 0
        # The head is two ASCII letters and two digits (see _IBAN_HEAD_RE).
        # Real check digits are 02 to 98. This also stops a bad "00" from passing with a later word.
        check = (ord(head[2]) - 48) * 10 + (ord(head[3]) - 48)
        if 2 <= check <= 98:
            pair = _IBAN_LETTER_PAIR[_IBAN_LETTER_ORD[head[0]]][_IBAN_LETTER_ORD[head[1]]]
            head_rem = ((pair % 97) * 100 + check) % 97
            body = _IBAN_BODY_RE.match(text, start + 4, min(start + 4 + _IBAN_BODY_SPAN, length))
            if body is not None:
                for end_offset, body_rem in _body_walk(body.group(0)):
                    if (body_rem * _IBAN_HEAD_FACTOR + head_rem) % 97 == 1:
                        chosen_end = start + 4 + end_offset
        if chosen_end:
            out.append(text[copied:start])
            out.append(PLACEHOLDER.format(kind="iban"))
            counts["iban"] += 1
            pos = copied = chosen_end
        else:
            # No hit: continue directly after the 4 characters of the head.
            pos = start + 4
    if not out:
        return text
    out.append(text[copied:])
    return "".join(out)


def _card_windows(run: str) -> list[tuple[int, int]]:
    """Return (start, end) offsets of card-number windows in a digit run.

    A window has 13 to 19 digits, starts with 2 to 6 and a first group of 4
    or more digits (phone numbers have shorter groups). It starts and ends at a
    group border: the run start or end, or a separator. A window must pass the
    Luhn check. Windows do not overlap. A longer match comes first.
    """
    groups: list[tuple[int, int]] = []
    index = 0
    length = len(run)
    while index < length:
        if run[index].isdigit():
            start = index
            while index < length and run[index].isdigit():
                index += 1
            groups.append((start, index))
        else:
            index += 1

    windows: list[tuple[int, int]] = []
    first = 0
    while first < len(groups):
        chosen: tuple[int, int] | None = None
        chosen_index = -1
        start = groups[first][0]
        first_len = groups[first][1] - groups[first][0]
        # The whole window is held as its digit string, so each step adds one group.
        digits = run[start : groups[first][1]]
        head_ok = first_len >= 4 and digits[0] in "23456"
        last = first
        while head_ok and last < len(groups):
            if last > first:
                digits += run[groups[last][0] : groups[last][1]]
            if len(digits) > 19:
                break
            if len(digits) >= 13 and _luhn_ok(digits):
                chosen = (start, groups[last][1])
                chosen_index = last
            last += 1
        if chosen is not None:
            windows.append(chosen)
            first = chosen_index + 1
        else:
            first += 1
    return windows


def _replace_cards(text: str, counts: dict[str, int]) -> str:
    """Replace each card number window found in the text."""
    out: list[str] = []
    pos = 0
    for match in _CARD_RUN_RE.finditer(text):
        run = match.group(0)
        base = match.start()
        for start, end in _card_windows(run):
            cut_start = base + start
            cut_end = base + end
            if cut_start < pos:
                continue
            out.append(text[pos:cut_start])
            out.append(PLACEHOLDER.format(kind="card"))
            counts["card"] += 1
            pos = cut_end
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact(text: str, cards: bool) -> tuple[str, dict[str, int]]:
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    totals = {kind: 0 for kind in KINDS}
    # A new marker can join two parts of the text into a new hit. So the pass runs
    # again until it finds nothing. Each hit removes plain text or joins markers,
    # so the loop ends.
    while True:
        text, counts = _redact_once(text, cards)
        if not any(counts.values()):
            return text, totals
        for kind, count in counts.items():
            totals[kind] += count


def _redact_once(text: str, cards: bool) -> tuple[str, dict[str, int]]:
    counts = {kind: 0 for kind in KINDS}
    result = _replace_private_keys(text, counts)
    result = _JWT_RE.sub(lambda m: _mask_jwt(m, counts), result)
    result = _API_KEY_RE.sub(lambda m: _mask_api_key(m, counts), result)
    result = _PASSWORD_RE.sub(lambda m: _mask_password(m, counts), result)
    result = _PASSWORD_OPTION_RE.sub(lambda m: _mask_password(m, counts), result)
    result = _AUTH_HEADER_RE.sub(lambda m: _mask_auth_header(m, counts), result)
    # The exact shapes go before the bare Bearer word. Otherwise the Bearer value
    # can take only the first part of the secret, and the tail stays in the text.
    result = _TELEGRAM_TOKEN_RE.sub(lambda m: _mask_telegram_token(m, counts), result)
    result = _URL_USERINFO_RE.sub(lambda m: _mask_url_userinfo(m, counts), result)
    result = _BEARER_RE.sub(lambda m: _mask_bearer(m, counts), result)
    result = _replace_iban(result, counts)
    if cards:
        result = _replace_cards(result, counts)
    return result, counts


def redact(text: str) -> tuple[str, dict[str, int]]:
    """Return the text with each secret replaced and the count for each kind."""
    return _redact(text, cards=True)


def redact_id(text: str) -> tuple[str, dict[str, int]]:
    """Redact an id-like field: all kinds except card numbers. Card numbers are not touched."""
    return _redact(text, cards=False)


def redact_text_fields(fields: dict[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
    """Redact each string value of a mapping. None values stay None. Return the totals."""
    totals = {kind: 0 for kind in KINDS}
    out: dict[str, Any] = {}
    for key, value in fields.items():
        if isinstance(value, str):
            clean, counts = redact(value)
            out[key] = clean
            for kind, count in counts.items():
                totals[kind] += count
        else:
            out[key] = value
    return out, totals
