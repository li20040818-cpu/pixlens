#!/usr/bin/env python3
"""PixLens: decode, validate, generate and audit Pix BR Code payloads.

A Pix QR code hides a plain-text EMV/BR Code payload: receiver, key,
amount and transaction ID. PixLens makes that text legible and checkable
before anyone pays. The CRC16 detects alteration of the payload; it does
not authenticate the receiver, and PixLens never contacts a bank.
"""
import argparse, json, os, re, sys, unicodedata
from collections import Counter
from decimal import Decimal

MAX_PAYLOAD = 1024  # Real payloads are a few hundred chars; cap abuse early.
GUI = "br.gov.bcb.pix"  # Globally unique identifier of the Pix scheme.
LABELS = {"00": "Payload format indicator", "01": "Point of initiation",
          "26": "Merchant account information (Pix)", "52": "Category code",
          "53": "Transaction currency", "54": "Transaction amount",
          "58": "Country code", "59": "Receiver name", "60": "Receiver city",
          "62": "Additional data field", "63": "CRC16 checksum"}
SUBLABELS = {"26": {"00": "Pix GUI", "01": "Pix key", "02": "Description",
                    "25": "Dynamic payload URL"},
             "62": {"05": "Transaction ID (txid)"}}
REQUIRED = ("00", "26", "52", "53", "58", "59", "60", "63")
TXID = re.compile(r"[A-Za-z0-9]{1,25}\Z")
AMOUNT = re.compile(r"\d{1,10}(\.\d{1,2})?\Z")  # EMV amount: max 13 chars.


def issue(issues, level, field, problem, fix):
    issues.append({"level": level, "field": field, "problem": problem, "fix": fix})


def err(issues, field, problem, fix):
    issue(issues, "error", field, problem, fix)


def warn(issues, field, problem, fix):
    issue(issues, "warning", field, problem, fix)


def crc16(text):
    """CRC16-CCITT (poly 0x1021, init 0xFFFF) as four uppercase hex digits."""
    crc = 0xFFFF
    for byte in text.encode("ascii", "replace"):
        crc ^= byte << 8
        for _ in range(8):
            crc = (crc << 1) ^ 0x1021 if crc & 0x8000 else crc << 1
            crc &= 0xFFFF
    return f"{crc:04X}"


def tlv(field_id, value):
    return f"{field_id}{len(value):02d}{value}"


def parse_level(text, base=0):
    """Parse one TLV level into (id, value, position) fields plus issues.

    Parsing stops at the first structural break: after a bad length, the
    remaining bytes cannot be trusted to align with field boundaries.
    """
    fields, issues, pos = [], [], 0
    while pos < len(text):
        at, header = base + pos, text[pos:pos + 4]
        if len(header) < 4 or not (header.isascii() and header.isdigit()):
            err(issues, "TLV", f"expected 2-digit ID and length at {at}, found {header!r}",
                "restore the missing header digits")
            break
        size = int(header[2:])
        value = text[pos + 4:pos + 4 + size]
        if len(value) < size:
            err(issues, header[:2],
                f"field {header[:2]} at {at} declares {size} chars, {len(value)} remain",
                "fix the declared length or restore the missing characters")
            break
        fields.append((header[:2], value, at))
        pos += 4 + size
    return fields, issues


def first(fields, field_id):
    return next((value for fid, value, _ in fields if fid == field_id), None)


def normalize(text):
    """BR Code name/city form: accents removed, uppercase, single spaces."""
    decomposed = unicodedata.normalize("NFKD", text)
    plain = "".join(c for c in decomposed if not unicodedata.combining(c))
    return " ".join(plain.upper().split())


def weighted_digit(digits, weights):
    rest = sum(int(d) * w for d, w in zip(digits, weights)) % 11
    return 0 if rest < 2 else 11 - rest


def check_digits_ok(digits, weights):
    if len(set(digits)) == 1:  # 111... passes the arithmetic, is not a document.
        return False
    first_digit = weighted_digit(digits[:-2], weights)
    second_digit = weighted_digit(digits[:-1], [weights[0] + 1] + weights)
    return digits[-2:] == f"{first_digit}{second_digit}"


def classify_key(key):
    """Return (kind, problem): kind is cpf/cnpj/email/phone/random/unknown."""
    for kind, size, weights in (("cpf", 11, list(range(10, 1, -1))),
                                ("cnpj", 14, [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2])):
        if re.fullmatch(rf"\d{{{size}}}", key):
            ok = check_digits_ok(key, weights)
            return kind, None if ok else f"{kind.upper()} check digits do not match"
    if re.fullmatch(r"\+55[1-9]\d{9,10}", key):
        return "phone", None
    if "@" in key:
        ok = len(key) <= 77 and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", key)
        return "email", None if ok else "malformed e-mail key or over 77 chars"
    uuid = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    if re.fullmatch(uuid, key):
        return "random", None
    return "unknown", "matches no Pix key type (CPF, CNPJ, e-mail, phone, random)"


def mask_key(key):
    """Hide most of a key: enough to recognise it, not enough to reuse it."""
    if "@" in key:
        user, _, domain = key.partition("@")
        return f"{user[:1]}***@{domain}"
    return f"{key[:3]}***{key[-2:]}" if len(key) > 6 else "***"


def expect(issues, fields, fid, wanted, problem):
    value = first(fields, fid)
    if value is not None and value != wanted:
        err(issues, fid, f"{problem}; found '{value}'", f"set field {fid} to '{wanted}'")


def valid_amount(text):
    return bool(AMOUNT.fullmatch(text)) and Decimal(text) > 0


def check_text(issues, fields, fid, limit, label):
    value = first(fields, fid)
    if value is None:
        return  # Absence is already reported as a required-field error.
    if not value.strip():
        err(issues, fid, f"{label} is blank", f"write the {label} (max {limit} chars)")
    elif len(value) > limit:
        err(issues, fid, f"{label} has {len(value)} chars, limit is {limit}",
            "shorten it deliberately; silent truncation hides the real receiver")
    elif value != normalize(value):
        warn(issues, fid, f"{label} '{value}' is not in BR Code form",
             f"use '{normalize(value)}' (accents removed, uppercase)")


def check_account(issues, account):
    sub_ids = [fid for fid, _, _ in account]
    for fid, count in Counter(sub_ids).items():
        if count > 1: err(issues, f"26/{fid}", f"subfield 26/{fid} appears {count} times",
                          "keep exactly one copy")
    gui = first(account, "00")
    if gui is None or gui.lower() != GUI:
        err(issues, "26/00", f"Pix GUI must be '{GUI}', found {gui!r}",
            "set subfield 26/00 to the Pix GUI")
    elif gui != GUI:
        warn(issues, "26/00", "Pix GUI should be lowercase", f"use '{GUI}' exactly")
    key, url = first(account, "01"), first(account, "25")
    if key and url:
        err(issues, "26", "payload carries both a Pix key (26/01) and a URL (26/25)",
            "keep exactly one: key for static, URL for dynamic")
    if not key and not url:
        err(issues, "26", "payload has neither a Pix key (26/01) nor a URL (26/25)",
            "add the key or URL the payment should go to")
    if key:
        kind, problem = classify_key(key)
        if problem: err(issues, "26/01", f"{kind} key is invalid: {problem}",
                        "confirm the key with the receiver before paying")
    if url and ("://" in url or " " in url):
        warn(issues, "26/25", "dynamic URL should omit the scheme and contain no spaces",
             "use the bare host/path form, e.g. pix.example.com/qr/abc")
    for fid in dict.fromkeys(sub_ids):
        if fid not in SUBLABELS["26"]:
            warn(issues, f"26/{fid}", f"subfield 26/{fid} is not in the Pix profile",
                 "keep it only if your payment provider documents it")


def validate(payload):
    """Return (issues, fields). Errors break BR Code rules; warnings smell."""
    issues = []
    if not payload:
        err(issues, "payload", "payload is empty", "paste the full QR payload text")
        return issues, []
    if len(payload) > MAX_PAYLOAD:
        err(issues, "payload", f"payload has {len(payload)} chars, limit {MAX_PAYLOAD}",
            "check for duplicated or pasted-together payloads")
        return issues, []
    invalid = next((i for i, c in enumerate(payload) if not 32 <= ord(c) <= 126), None)
    if invalid is not None:
        err(issues, "payload",
            f"character {payload[invalid]!r} at {invalid} is not printable ASCII",
            "BR Code payloads are printable ASCII only; remove accents and breaks")
    fields, parse_issues = parse_level(payload)
    issues.extend(parse_issues)
    if parse_issues:
        return issues, fields  # Structure is broken; deeper checks would be noise.
    ids = [fid for fid, _, _ in fields]
    for fid, count in Counter(ids).items():
        if count > 1: err(issues, fid, f"field {fid} appears {count} times",
                          "keep exactly one copy of each field")
    for fid in REQUIRED:
        if fid not in ids: err(issues, fid, f"required field {fid} ({LABELS[fid]}) absent",
                               "add the field in canonical BR Code order")
    for fid in dict.fromkeys(ids):
        if fid not in LABELS: warn(issues, fid, f"field {fid} is not in the Pix profile",
                                   "keep it only if another scheme really needs it")
    if ids != sorted(ids):
        warn(issues, "payload", "fields are not in canonical ascending order",
             "order fields 00, 01, 26, 52, 53, 54, 58, 59, 60, 62, 63")
    if ids[0] != "00" or first(fields, "00") != "01":
        err(issues, "00", "payload must start with field 00 = '01'", "start with 000201")
    if ids[-1] != "63":
        err(issues, "63", "CRC field 63 is not the last field",
            "move 63 to the end; nothing may follow the CRC")
    method = first(fields, "01")
    if method is not None and method not in ("11", "12"):
        warn(issues, "01", f"point of initiation '{method}' is not 11 or 12",
             "use 11 for reusable static, 12 for single-use dynamic payloads")
    if "26" in ids:
        account, sub_issues = parse_level(first(fields, "26"))
        issues.extend(sub_issues)
        if not sub_issues:
            check_account(issues, account)
    mcc = first(fields, "52")
    if mcc is not None and not re.fullmatch(r"\d{4}", mcc):
        err(issues, "52", f"category code '{mcc}' is not four digits",
            "use the 4-digit MCC, or 0000 when not informed")
    expect(issues, fields, "53", "986", "currency must be 986 (BRL)")
    expect(issues, fields, "58", "BR", "country code must be BR")
    amount = first(fields, "54")
    if amount is not None and not valid_amount(amount):
        err(issues, "54", f"amount '{amount}' is not positive with dot and <=2 decimals",
            "write e.g. 10.50; no comma, no sign, no thousands separator")
    check_text(issues, fields, "59", 25, "receiver name")
    check_text(issues, fields, "60", 15, "receiver city")
    additional = first(fields, "62")
    if additional is not None:
        subs, sub_issues = parse_level(additional)
        issues.extend(sub_issues)
        txid = first(subs, "05")
        if txid is not None and txid != "***" and not TXID.fullmatch(txid):
            err(issues, "62/05", f"txid '{txid}' must be 1-25 letters/digits, or ***",
                "remove symbols and spaces from the txid")
        for fid, _, _ in subs:
            if fid not in SUBLABELS["62"]:
                warn(issues, f"62/{fid}", f"subfield 62/{fid} is not in the Pix profile",
                     "keep it only if your payment provider documents it")
    crc_value = first(fields, "63")
    if crc_value is not None and ids[-1] == "63":
        expected = crc16(payload[:-4])
        if not re.fullmatch(r"[0-9A-Fa-f]{4}", crc_value):
            err(issues, "63", f"CRC '{crc_value}' is not four hex digits",
                "end the payload with 6304 plus four hex digits")
        elif crc_value.upper() != expected:
            err(issues, "63", f"CRC mismatch: payload says {crc_value.upper()}, "
                f"computed {expected}", "payload was altered or corrupted; do not pay")
        elif crc_value != expected:
            warn(issues, "63", "CRC hex should be uppercase", f"write {expected}")
    return issues, fields
