# PixLens

Decode, validate, generate and audit Pix BR Code payloads — the plain text
hidden inside a Pix QR code — before anyone pays.

**Discipline:** Sprint (Code Olympics Winter Championship 2026)

## Why it exists

Pix is Brazil's instant-payment system. A Pix QR code looks opaque, but it
encodes a plain-text EMV/BR Code payload naming the receiver, the Pix key
or dynamic URL, the amount and a transaction ID. That text is exactly what
a payer should be able to inspect: a swapped QR code at a shop counter, a
tampered amount in a forwarded message, or a key with wrong check digits
all become visible once the payload is legible. PixLens makes it legible
and checkable, offline, with no dependencies.

## Quick start

Requires Python 3.10 or newer. Nothing to install.

```bash
python3 -m unittest discover -v   # run the test suite
python3 pixlens.py decode 00020126580014br.gov.bcb.pix0136123e4567-e89b-12d3-a456-4266554400005204000053039865802BR5913FULANO\ DE\ TAL6008BRASILIA62070503***63049762
```

All examples in this README use fictitious keys and names.

## Commands

Every command accepts `--json` for machine-readable output. Payloads can be
passed as an argument, as a file path, or on stdin with `-`. Exit codes:
`0` success/valid, `1` invalid payload (or an invalid line in an audit),
`2` usage or reading error. Expected failures never print a traceback.

### decode — see what a payload says

```text
$ python3 pixlens.py generate --key 12345678909 --name "Loja do José" \
    --city "São Paulo" --amount 10.50 --txid PEDIDO123
warning: name normalized to 'LOJA DO JOSE'      (stderr)
warning: city normalized to 'SAO PAULO'         (stderr)
00020126330014br.gov.bcb.pix011112345678909520400005303986540510.505802BR5912LOJA DO JOSE6009SAO PAULO62130509PEDIDO1236304BBEB

$ python3 pixlens.py decode 00020126330014br.gov.bcb.pix011112345678909520400005303986540510.505802BR5912LOJA\ DO\ JOSE6009SAO\ PAULO62130509PEDIDO1236304BBEB
Type: static
Receiver: LOJA DO JOSE (SAO PAULO)
Key (cpf): 123***09
Amount: BRL 10.50
Txid: PEDIDO123
Fields:
  00 Payload format: 01
  26 Merchant account (Pix)
    00 Pix GUI: br.gov.bcb.pix
    01 Pix key: 123***09
  52 Category: 0000
  53 Currency: 986
  54 Amount: 10.50
  58 Country: BR
  59 Receiver: LOJA DO JOSE
  60 City: SAO PAULO
  62 Additional
    05 Transaction ID: PEDIDO123
  63 CRC16 checksum: BBEB
Validation: no errors or warnings.
Note: CRC detects alteration; it does not authenticate the receiver.
```

The key is masked by default; `--show-key` reveals it explicitly. Unknown
fields are preserved in the tree and flagged as warnings, never hidden.

### validate — check a payload before paying

```text
$ python3 pixlens.py validate <payload with the amount changed to 99.99>
INVALID: 1 error(s), 0 warning(s)
ERROR [63] CRC mismatch: says BBEB, computed C0DC Fix: do not pay
```

Every issue names the field, the problem and the fix. Validation covers:
size and printable-ASCII limits; TLV structure (truncation, bad headers,
trailing data); duplicated and missing required fields; the Pix GUI;
key-versus-URL exclusivity; key classification (CPF, CNPJ, e-mail, phone,
random) with CPF/CNPJ check digits; currency, country and category code;
amount format; receiver name/city limits and normalization; txid format;
and the CRC16 recomputed over the payload.

### generate — build a payload

Static (key) or dynamic (URL), never both. Name and city are normalized to
BR Code form (accents removed, uppercase) with a warning on stderr; values
outside the limits are rejected, never silently truncated. Only the payload
goes to stdout, so it pipes cleanly. `--json` adds generation metadata.

```bash
python3 pixlens.py generate --url pix.example.com/qr/abc123 \
    --name "Loja Teste" --city Recife
```

### audit — check many payloads at once

One payload per line, from a file or stdin. Reports totals, duplicates,
the sum of valid amounts, grouping by masked key, the most frequent errors
and the failing lines. `--json` emits one result per line plus the summary.

```text
$ python3 pixlens.py audit payloads.txt
Payloads: 4  Valid: 3  Invalid: 1  Duplicates: 1
Sum of valid amounts: BRL 21.00
By key:
  123***09: 2
Most frequent errors:
  1x bad ID/length header at 0: 'garb'
Line 4: bad ID/length header at 0: 'garb'
```

## What validation means

Validation proves the payload is well-formed BR Code and internally
consistent, and that its CRC16 matches its contents. **The CRC detects
alteration or corruption; it does not authenticate the receiver.** A
payload can be perfectly valid and still point to a stranger's key.
PixLens never contacts a bank, never fetches a dynamic URL, and never
executes a payment.

## Design decisions

- **One file, standard library only.** `pixlens.py` runs on a clean
  Python 3.10+ install; there is nothing to pip-install.
- **Defensive parsing.** Size caps, printable-ASCII checks and a TLV
  parser that stops at the first structural break with the exact position,
  because after a bad length the remaining bytes cannot be trusted.
- **Actionable diagnostics.** Issues are structured data
  (`level`, `field`, `problem`, `fix`) rendered for humans or JSON.
- **Privacy by default.** Keys are masked in every output unless
  `--show-key` is given; examples and tests use fictitious data only.
- **No network, ever.** Dynamic URLs are reported, never fetched.

## Line budget

Sprint limit: 300 counted lines (non-blank, non-comment; docstrings count
as comments; lines over 120 characters count multiple times), measured
with the official counter from the brief, included in this repository:

```text
$ python3 sprint_count.py
   292  pixlens.py
   292  TOTAL of 300: inside the limit
        3 test file(s) not counted
```

Longest source line: 115 characters.

## Limitations

- Does not read or draw QR code images; input is the payload text.
- Does not verify that a key exists or who owns it; that needs a bank.
- Does not fetch dynamic-payload URLs or resolve DNS.
- Covers the Pix BR Code profile only, not other payment schemes.
- Amounts are validated as text/decimal values, not settled or converted.

## Tests

```bash
python3 -m unittest discover -v
```

41 tests cover: CRC16 known vector and tamper detection; static and
dynamic payloads; generate → decode → validate round-trips; truncated,
duplicated, missing and unknown fields; wrong GUI; key+URL together; bad
amounts; name/city limits and accents; txid rules; every key type with
check-digit failures; hostile inputs (empty, oversized, control characters,
internal spaces); a mass mutation sweep (every-position replace/delete/
insert and every truncation of both golden payloads, plus 3,000 seeded
fuzz strings) proving no input crashes the tool; mixed audit batches with
duplicates; CLI exit codes, JSON output, stdin and absence of tracebacks;
and key masking.

## AI use

AI tools were used during the 72-hour window as a pair-programming and
review aid for implementation, test design and documentation. The project
code was written and committed during the competition window, and the
entrant is responsible for reviewing and being able to explain the
submitted code.

## Demo

[Watch the 82-second demo video](demo.mp4) — decode, tamper detection,
generation with round-trip, batch audit, line counter and tests, using the
fictitious examples from this README.
