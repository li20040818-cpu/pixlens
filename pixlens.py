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
