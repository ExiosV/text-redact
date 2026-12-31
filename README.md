# text-redact

Replace secrets, IBAN and card numbers in text with typed markers.

Each hit becomes `[REDACTED:<kind>]` and the count for each kind is returned.
The library uses the Python standard library only (Python 3.11 or newer) and
has no dependencies.

## Install

```sh
pip install "text-redact @ git+https://github.com/ExiosV/text-redact@v0.1.1"
```

## API

- `redact(text) -> (text, counts)`: replace all kinds and return the new text and a
  `dict` with the count for each kind.
- `redact_id(text) -> (text, counts)`: the same, but card numbers stay unchanged.
  Use it for id-like fields.
- `redact_text_fields(fields) -> (fields, counts)`: apply `redact` to each string value
  of a mapping. Other values (for example `None` or numbers) stay as they are. The counts
  are the totals.
- `KINDS`: the tuple of kind names.
- `PLACEHOLDER`: the marker format, `[REDACTED:{kind}]`.

A second pass over redacted text changes nothing and counts nothing.

## Kinds

| Kind | What it finds | Notes |
| --- | --- | --- |
| `jwt` | a JSON Web Token that starts with `eyJ` and has three parts | The signature can be empty (two parts and a final dot). |
| `password` | a password key and its value | The key stays. Keys: `password`, `passwords`, `passwd`, `pwd`, `passphrase` and Russian forms. Separators: `:`, `=`, two- and three-character operators such as `:=`, `==` and `=>`, a dash with spaces, and the words `is`, `was`, `это`, `такой`, also with `:` after the word. The key can be quoted (`"password" is "x"`, `"password" - x`; straight, curly, `«»` or escaped quotes). A type name `str`, `string` or `bytes`, also as `Optional[str]` or `str \| None`, between `:` and `=` is skipped. A command line option with a space (`--password x`, `--passwd`, `--pwd`, `--passphrase`) is a hit; `--password-file` and `--password-stdin` are not, and a next word that starts with `-` is not a value. A quoted value (`"`, `'`, `“ ”`, `‘ ’`, `« »`, or an escaped quote with 1 to 7 backslashes) ends at its closing quote, and a doubled quote (`'it''s'`) stays inside. An unquoted value can be `Bearer <token>`: with a digit or 8 or more characters in the token, the whole value becomes the marker. |
| `iban` | an IBAN | The match must pass the mod-97 check. Groups can have one separator. |
| `card` | a card number of 13 to 19 digits | The match must pass the Luhn check. `redact_id` does not touch it. |
| `api_key` | a secret-like token: `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `sk-`, `AKIA`, `xox[abp]-` prefixes | |
| `private_key` | a PEM block: PKCS (`-----BEGIN ... PRIVATE KEY-----`) or PGP (`-----BEGIN PGP PRIVATE KEY BLOCK-----`), also the SSH2 form with four dashes | The block runs to its `-----END ...-----` line. An unterminated block goes to the end of the text. |
| `bearer` | the value of an `Authorization` header with `Bearer`, `Basic` or `Token`, or a value after the word `Bearer` | The prefix stays. The header form masks the first value after the scheme word. The bare `Bearer` word is common in prose, so that form hits only when the value has 8 or more characters with a digit, or 20 or more characters. |
| `telegram_token` | a Telegram bot token: 8 or more digits, `:`, 35 token characters | |
| `url_userinfo` | `user:password@` or `token@` after `scheme://` | The scheme and `@` stay. The user can be an e-mail address. A password can hold `@`: the match takes the last `@` before `/`, white space, `<` or `>`. Without `:`, a query (`?`) or fragment (`#`) is not userinfo; with `:`, the password can hold `?` and `#` (see Limits). |

Separators between groups: one space, U+00A0, U+202F, U+2009, newline, hyphen,
or one of U+2010 to U+2015.

## Limits

- Patterns are not complete. Secrets with other shapes pass through unchanged.
- The patterns find shapes, not meaning. `password is required` becomes
  `password is [REDACTED:password]`.
- The text should be plain text, not an encoded or encrypted form.
- The scan time grows linearly with the text. A test checks 1 MB hostile strings
  for each kind.
- `redact_text_fields` reads only the top level of the mapping. A string inside a
  nested list or `dict` passes through unredacted.
- `redact` and `redact_id` raise `TypeError` when the text is not a string.
- An unquoted password value ends at the first white space, so the later words of
  a passphrase stay. A bare `Bearer` value ends at the first character that is
  not an ASCII letter, a digit or one of `. _ ~ + / = : -`.
- A quoted password value ends at its closing quote. Word characters glued to
  that quote belong to the value. A quote after a backslash does not end it, and
  a doubled quote (`''` or `""`) stays inside. An escaped quoted value
  (`\"x y\"`, up to 7 backslashes) ends at the same escaped quote, and a quote
  with more backslashes in front of it stays inside. An unterminated quoted
  value ends at the first white space.
- A curly or angle quoted value ends at the matching closing quote. A mismatch
  (`“x y»`) or a second opening quote inside makes the value end at white
  space. A single curly quote pair (`‘ ’`) ends at the first `’`, so an
  apostrophe inside (`‘it’s x’`) leaves a tail. Low quotes (`„ “`) are not
  quotes for the scan.
- A quoted key with a link word or a dash (`"password" is x`) is a hit, so prose
  such as `the "password" is required` becomes `... is [REDACTED:password]`.
- A command line option is a hit only with `--` in front, the full name
  `password`, `passwd`, `pwd` or `passphrase`, and spaces or tabs before the
  value. The next word is the value, also in prose (`the --password flag`).
  A value on the next line, a short option (`-p x`) and other option names
  (`--db-password x`) are not hits. `--password=x` is a hit by the `=` rule.
  A shell variable (`--password $PW`) is a value and becomes the marker.
- `password: Bearer abcdefg` (fewer than 8 characters, no digit) masks only the
  word `Bearer`; the token stays.
- A YAML block value (`|` or `>`) is masked up to the first white space: only
  the first word of the first line is the value. Later words and lines of the
  block stay.
- A type name other than `str`, `string` or `bytes` (also inside `Optional[...]`
  or with `| None`), for example `password: SecretStr = "x"` or
  `password: Optional[int] = 1`, becomes the value, and the real value stays.
  A type without `=` (`password: Optional[str]`) is masked as a value.
- An IBAN with letters or digits glued to its end is a miss, for example
  `DE89370400440532013000abc`.
- A card number must start with 2 to 6, and its first group must have 4 or more
  digits. Other numbers stay, also when they pass the Luhn check.
- The bare `Bearer` limit can miss a token of fewer than 8 characters, or of
  fewer than 20 characters with no digit. An `Authorization` header with
  `Bearer`, `Basic` or `Token` is always a hit, but only its first value: a
  later value after a comma can stay. Other schemes, for example `Digest`, are
  a miss.
- A URL userinfo hit needs an `@` after the user and password. Without `:`, the
  user part stops at `/`, `?`, `#`, `<`, `>` and white space. With `:`, the
  password stops at `/`, white space, `<` and `>`, so a password with an
  unencoded `/` is a miss: the URL stays unchanged and the password stays. With
  `:`, the password can hold `?` and `#`. A wrong mask is possible for a host
  with a port and no path: `http://localhost:8080?mail=a@b.com` becomes
  `http://[REDACTED:url_userinfo]@b.com`.
- A JWT-like word that starts with `eyJ` and has two parts and a final dot is a
  hit also when the dot only ends a sentence.
- A private key block is one hit. Text inside the block is not scanned again.

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q
.venv/bin/ruff check .
```

## License

MIT, see `LICENSE`.
