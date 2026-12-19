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

MAX_PAYLOAD, GUI = 1024, "br.gov.bcb.pix"  # Size cap; Pix scheme identifier.
LABELS = {"00": "Payload format", "01": "Point of initiation", "52": "Category",
          "26": "Merchant account (Pix)", "53": "Currency", "54": "Amount",
          "58": "Country", "59": "Receiver", "60": "City", "62": "Additional",
          "63": "CRC16 checksum"}
SUBLABELS = {"26": {"00": "Pix GUI", "01": "Pix key", "02": "Description",
                    "25": "Dynamic URL"}, "62": {"05": "Transaction ID"}}
REQUIRED = ("00", "26", "52", "53", "58", "59", "60", "63")
TXID, AMOUNT = re.compile(r"[A-Za-z0-9]{1,25}\Z"), re.compile(r"\d{1,10}(\.\d{1,2})?\Z")


def add_issue(issues, level, field, problem, fix):
    issues.append({"level": level, "field": field, "problem": problem, "fix": fix})


def add_error(issues, field, problem, fix): add_issue(issues, "error", field, problem, fix)
def add_warning(issues, field, problem, fix): add_issue(issues, "warning", field, problem, fix)


def first(fields, fid):
    """First value with this ID, or None; duplicates are flagged elsewhere."""
    return next((v for i, v, _ in fields if i == fid), None)


def dump(data): print(json.dumps(data, indent=2, ensure_ascii=False))


def crc16(text):
    """CRC16-CCITT (poly 0x1021, init 0xFFFF) as four uppercase hex digits."""
    crc = 0xFFFF
    for byte in text.encode("ascii", "replace"):
        crc ^= byte << 8
        for _ in range(8): crc = ((crc << 1) ^ 0x1021 if crc & 0x8000 else crc << 1) & 0xFFFF
    return f"{crc:04X}"


def tlv(field_id, value): return f"{field_id}{len(value):02d}{value}"


def parse_level(text, base=0):
    """Parse one TLV level into (id, value, position) fields plus issues.

    Parsing stops at the first structural break: after a bad length, the
    remaining bytes cannot be trusted to align with field boundaries.
    """
    fields, issues, pos = [], [], 0
    while pos < len(text):
        at, header = base + pos, text[pos:pos + 4]
        if len(header) < 4 or not (header.isascii() and header.isdigit()):
            add_error(issues, "TLV", f"bad ID/length header at {at}: {header!r}", "2-digit ID + length")
            break
        size = int(header[2:])
        value = text[pos + 4:pos + 4 + size]
        if len(value) < size:
            add_error(issues, header[:2], f"at {at} declares {size}, {len(value)} remain", "fix length")
            break
        fields.append((header[:2], value, at))
        pos += 4 + size
    return fields, issues


def normalize(text):
    """BR Code name/city form: accents removed, uppercase, single spaces."""
    plain = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return " ".join(plain.upper().split())


def check_digits_ok(digits, weights):
    """CPF/CNPJ verifier digits: weighted sum mod 11, 0 when remainder < 2."""
    if len(set(digits)) == 1: return False  # 111... is not a real document.
    def verifier(part, part_weights):
        remainder = sum(int(d) * w for d, w in zip(part, part_weights)) % 11
        return 0 if remainder < 2 else 11 - remainder
    first_digit = verifier(digits[:-2], weights)
    second_digit = verifier(digits[:-1], [weights[0] + 1] + weights)
    return digits[-2:] == f"{first_digit}{second_digit}"


def classify_key(key):
    """Return (kind, problem): kind is cpf/cnpj/email/phone/random/unknown."""
    for kind, size, weights in (("cpf", 11, list(range(10, 1, -1))),
                                ("cnpj", 14, [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2])):
        if re.fullmatch(rf"\d{{{size}}}", key):
            ok = check_digits_ok(key, weights)
            return kind, None if ok else f"{kind.upper()} check digits do not match"
    if re.fullmatch(r"\+55[1-9]\d{9,10}", key): return "phone", None
    if "@" in key:
        ok = len(key) <= 77 and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", key)
        return "email", None if ok else "malformed e-mail key or over 77 chars"
    uuid = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    if re.fullmatch(uuid, key): return "random", None
    return "unknown", "matches no Pix key type (CPF, CNPJ, e-mail, phone, random)"


def mask_key(key):
    """Hide most of a key: enough to recognise it, not enough to reuse it."""
    if "@" in key: return f"{key[0]}***@{key.partition('@')[2]}"
    return f"{key[:3]}***{key[-2:]}" if len(key) > 6 else "***"


def valid_amount(text): return bool(AMOUNT.fullmatch(text)) and Decimal(text) > 0


def check_account(issues, account):
    sub_ids = [fid for fid, _, _ in account]
    dup = [fid for fid, c in Counter(sub_ids).items() if c > 1]
    if dup:
        add_error(issues, "26", f"duplicated subfields: {', '.join(dup)}", "keep one copy each")
    gui, key, url = first(account, "00"), first(account, "01"), first(account, "25")
    checks = [
        (gui is None or gui.lower() != GUI, "26/00", f"GUI must be '{GUI}', found {gui!r}", "set 26/00"),
        (bool(key) and bool(url), "26", "both key (26/01) and URL (26/25)", "keep exactly one"),
        (not key and not url, "26", "neither key (26/01) nor URL (26/25)", "add key or URL"),
    ]
    for failed, fid, problem, fix in checks:
        if failed: add_error(issues, fid, problem, fix)
    if gui and gui.lower() == GUI and gui != GUI:
        add_warning(issues, "26/00", "GUI lowercase", GUI)
    if key:
        kind, problem = classify_key(key)
        if problem: add_error(issues, "26/01", f"{kind} key is invalid: {problem}", "confirm the key")
    if url and ("://" in url or " " in url):
        add_warning(issues, "26/25", "URL has scheme/space", "bare host/path")
    unknown = [f for f in dict.fromkeys(sub_ids) if f not in SUBLABELS["26"]]
    if unknown: add_warning(issues, "26", f"unknown subfields: {', '.join(unknown)}", "documented only")


def validate(payload):
    """Return (issues, fields). Errors break BR Code rules; warnings smell."""
    issues = []
    if not payload or len(payload) > MAX_PAYLOAD:
        add_error(issues, "payload", "empty" if not payload else f"too long: {len(payload)} chars", "paste one")
        return issues, []
    invalid = next((i for i, c in enumerate(payload) if not 32 <= ord(c) <= 126), None)
    if invalid is not None:
        add_error(issues, "payload", f"{payload[invalid]!r} at {invalid} is not printable ASCII", "remove it")
    fields, parse_issues = parse_level(payload)
    issues.extend(parse_issues)
    if parse_issues: return issues, fields  # Deeper checks would be noise.
    ids = [fid for fid, _, _ in fields]
    value = {fid: first(fields, fid) for fid in LABELS}
    for fid, count in Counter(ids).items():
        if count > 1: add_error(issues, fid, f"field {fid} appears {count} times", "keep one copy")
    missing = [fid for fid in REQUIRED if fid not in ids]
    if missing: add_error(issues, "payload", f"required fields absent: {', '.join(missing)}", "add them")
    unknown = [f for f in dict.fromkeys(ids) if f not in LABELS]
    if unknown: add_warning(issues, "payload", f"unknown fields: {', '.join(unknown)}", "keep if needed")
    checks = [
        (ids[0] != "00" or value["00"] != "01", "00", "must start with 00 = '01'", "start 000201"),
        (ids[-1] != "63", "63", "CRC field 63 is not last", "nothing may follow the CRC"),
        (not re.fullmatch(r"\d{4}", value["52"] or "0000"), "52", f"bad category '{value['52']}'", "MCC or 0000"),
        (value["53"] not in (None, "986"), "53", f"currency must be 986, found '{value['53']}'", "set 986"),
        (value["58"] not in (None, "BR"), "58", f"country must be BR, found '{value['58']}'", "set BR"),
        (value["54"] is not None and not valid_amount(value["54"]), "54",
         f"bad amount '{value['54']}'", "positive, dot, <=2 decimals, e.g. 10.50"),
    ]
    for failed, fid, problem, fix in checks:
        if failed: add_error(issues, fid, problem, fix)
    if "26" in ids:
        account, sub_issues = parse_level(value["26"])
        issues.extend(sub_issues)
        if not sub_issues: check_account(issues, account)
    for fid, limit, label in (("59", 25, "receiver name"), ("60", 15, "receiver city")):
        text = value[fid]
        if text is None: continue  # Absence is already a required-field error.
        if not text.strip(): add_error(issues, fid, f"{label} is blank", f"max {limit} chars")
        elif len(text) > limit: add_error(issues, fid, f"{label} {len(text)} chars, limit {limit}", "shorten")
        elif text != normalize(text):
            add_warning(issues, fid, f"{label} not normalized", f"use '{normalize(text)}'")
    if value["62"] is not None:
        subs, sub_issues = parse_level(value["62"])
        issues.extend(sub_issues)
        txid = first(subs, "05")
        if txid is not None and txid != "***" and not TXID.fullmatch(txid):
            add_error(issues, "62/05", f"txid '{txid}' must be 1-25 alnum or ***", "remove symbols")
    if value["63"] is not None and ids[-1] == "63":
        expected = crc16(payload[:-4])
        if not re.fullmatch(r"[0-9A-Fa-f]{4}", value["63"]):
            add_error(issues, "63", f"CRC '{value['63']}' is not four hex digits", "end 6304 + hex")
        elif value["63"].upper() != expected:
            add_error(issues, "63", f"CRC mismatch: says {value['63'].upper()}, computed {expected}", "do not pay")
        elif value["63"] != expected:
            add_warning(issues, "63", "CRC hex should be uppercase", f"write {expected}")
    return issues, fields


def build(key=None, url=None, name="", city="", amount=None, txid=None, description=None):
    """Return (payload, warnings); raise ValueError listing every problem."""
    problems, warnings = [], []
    kind, problem = classify_key(key) if key else (None, None)
    if problem: problems.append(f"invalid {kind} key: {problem}")
    clean_name, clean_city = normalize(name), normalize(city)
    for label, original, clean in (("name", name, clean_name), ("city", city, clean_city)):
        if clean and clean != original: warnings.append(f"{label} normalized to '{clean}'")
    account = tlv("00", GUI) + (tlv("01", key) if key else tlv("25", url or ""))
    if description: account += tlv("02", description)
    text_ok = lambda text, limit: 0 < len(text) <= limit and re.fullmatch(r"[A-Z0-9 .'-]+", text)
    checks = [
        (bool(key) == bool(url), "give exactly one of --key (static) or --url (dynamic)"),
        (bool(url) and ("://" in url or not all(33 <= ord(c) <= 126 for c in url)),
         "URL must be bare printable host/path, no scheme"),
        (bool(description) and (bool(url) or len(description) > 72
         or not all(32 <= ord(c) <= 126 for c in description)),
         "description: static, max 72, printable ASCII"),
        (not text_ok(clean_name, 25), f"name '{clean_name}' must be 1-25 BR Code chars"),
        (not text_ok(clean_city, 15), f"city '{clean_city}' must be 1-15 BR Code chars"),
        (amount is not None and not valid_amount(amount), f"amount '{amount}' is invalid"),
        (txid is not None and not TXID.fullmatch(txid), f"txid '{txid}' must be 1-25 alnum"),
        (len(account) > 99, f"account template {len(account)} chars, limit 99; shorten it"),
    ]
    problems += [message for failed, message in checks if failed]
    if problems: raise ValueError("\n".join(problems))
    # Assemble in canonical BR Code field order; optionals slot in by ID.
    parts = [tlv("00", "01")]
    if url: parts.append(tlv("01", "12"))  # Dynamic payloads are single-use.
    parts += [tlv("26", account), tlv("52", "0000"), tlv("53", "986")]
    if amount is not None: parts.append(tlv("54", f"{Decimal(amount):.2f}"))
    parts += [tlv("58", "BR"), tlv("59", clean_name), tlv("60", clean_city),
              tlv("62", tlv("05", txid or "***"))]
    body = "".join(parts) + "6304"
    return body + crc16(body), warnings


def summarize(fields, show_key=False):
    account, additional = parse_level(first(fields, "26") or "")[0], parse_level(first(fields, "62") or "")[0]
    key, url = first(account, "01"), first(account, "25")
    return {"type": "dynamic" if url else "static", "receiver": first(fields, "59"),
            "city": first(fields, "60"), "key_type": classify_key(key)[0] if key else None,
            "key": key if show_key else (mask_key(key) if key else None), "url": url,
            "amount": first(fields, "54"), "txid": first(additional, "05"),
            "description": first(account, "02")}


def tree(fields, labels=LABELS, show_key=False, parent=None):
    rows = []
    for fid, value, _ in fields:
        shown = mask_key(value) if parent == "26" and fid == "01" and not show_key else value
        row = {"id": fid, "label": labels.get(fid, "Unknown field"), "value": shown}
        if parent is None and fid in SUBLABELS:
            row["children"] = tree(parse_level(value)[0], SUBLABELS[fid], show_key, fid)
        rows.append(row)
    return rows


def render_tree(rows, depth=0):
    for row in rows:
        value = "" if "children" in row else f": {row['value']}"
        yield f"{'  ' * (depth + 1)}{row['id']} {row['label']}{value}"
        yield from render_tree(row.get("children", []), depth + 1)


def render_issues(issues):
    return [f"{i['level'].upper()} [{i['field']}] {i['problem']} Fix: {i['fix']}" for i in issues]


def render_decode(issues, fields, show_key=False):
    s = summarize(fields, show_key)
    lines = [f"Type: {s['type']}", f"Receiver: {s['receiver'] or '?'} ({s['city'] or '?'})"]
    if s["key"]: lines.append(f"Key ({s['key_type']}): {s['key']}")
    if s["url"]: lines.append(f"Dynamic URL: {s['url']} (not fetched)")
    if s["description"]: lines.append(f"Description: {s['description']}")
    lines += [f"Amount: BRL {s['amount']}" if s["amount"] else "Amount: payer chooses",
              f"Txid: {s['txid'] or 'none'}", "Fields:"]
    lines += render_tree(tree(fields, show_key=show_key))
    lines += render_issues(issues) or ["Validation: no errors or warnings."]
    lines.append("Note: CRC detects alteration; it does not authenticate the receiver.")
    return "\n".join(lines)


def audit(lines):
    """Validate many payloads at once: totals, duplicates, sums, grouping."""
    results, seen, by_key, amount_total = [], Counter(), Counter(), Decimal(0)
    for number, raw in enumerate(lines, 1):
        if not raw.strip(): continue
        issues, fields = validate(raw.strip())
        errors = [i["problem"] for i in issues if i["level"] == "error"]
        s = summarize(fields)
        seen[raw.strip()] += 1
        if s["key"]: by_key[s["key"]] += 1
        if not errors and s["amount"]: amount_total += Decimal(s["amount"])
        results.append(dict(line=number, valid=not errors, errors=errors, key=s["key"], amount=s["amount"]))
    frequent = Counter(p for r in results for p in r["errors"])
    return {"total": len(results), "valid": sum(r["valid"] for r in results),
            "invalid": sum(not r["valid"] for r in results),
            "duplicates": sum(c - 1 for c in seen.values() if c > 1),
            "valid_amount_total": str(amount_total), "by_masked_key": dict(by_key.most_common()),
            "frequent_errors": [{"problem": p, "count": c} for p, c in frequent.most_common(5)],
            "results": results}


def render_audit(report):
    lines = [f"Payloads: {report['total']}  Valid: {report['valid']}  Invalid: {report['invalid']}  "
             f"Duplicates: {report['duplicates']}", f"Sum of valid amounts: BRL {report['valid_amount_total']}"]
    if report["by_masked_key"]: lines += ["By key:"] + [f"  {k}: {c}" for k, c in report["by_masked_key"].items()]
    if report["frequent_errors"]:
        lines += ["Most frequent errors:"] + [f"  {e['count']}x {e['problem']}" for e in report["frequent_errors"]]
    lines += [f"Line {r['line']}: {'; '.join(r['errors'])}" for r in report["results"] if not r["valid"]]
    return "\n".join(lines)


def read_input(argument, split=False):
    """Text from argument, an existing file path, '-' or stdin."""
    if argument and argument != "-" and (split or os.path.isfile(argument)):
        with open(argument, encoding="utf-8") as handle: text = handle.read()
    else: text = argument if argument and argument != "-" else sys.stdin.read()
    return text.splitlines() if split else text.strip()


def build_parser():
    parser = argparse.ArgumentParser(prog="pixlens", description="Decode, validate, generate, audit Pix.")
    sub = parser.add_subparsers(dest="command", required=True)
    cmd = {name: sub.add_parser(name, help=f"{name} Pix") for name in "decode validate generate audit".split()}
    for name in ("decode", "validate"):
        cmd[name].add_argument("payload", nargs="?", help="payload text, file, or - for stdin")
    cmd["decode"].add_argument("--show-key", action="store_true", help="show the full Pix key")
    cmd["audit"].add_argument("file", nargs="?", help="file path, or - for stdin")
    options = (("--key", "Pix key (static)", False), ("--url", "dynamic URL", False),
               ("--name", "receiver name (max 25)", True), ("--city", "receiver city (max 15)", True),
               ("--amount", "amount in BRL, e.g. 10.50", False), ("--txid", "txid, 1-25 alnum", False),
               ("--description", "description (static)", False))
    for flag, help_text, required in options: cmd["generate"].add_argument(flag, help=help_text, required=required)
    for command in cmd.values(): command.add_argument("--json", action="store_true", help="JSON output")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command in ("decode", "validate"):
            issues, fields = validate(read_input(args.payload))
            errors = any(i["level"] == "error" for i in issues)
            show_key = getattr(args, "show_key", False)
            if args.json:
                dump({"valid": not errors, "issues": issues, "summary": summarize(fields, show_key),
                      "fields": tree(fields, show_key=show_key)})
            elif args.command == "decode": print(render_decode(issues, fields, show_key))
            else:
                count = sum(i["level"] == "error" for i in issues)
                head = f"{'INVALID' if count else 'VALID'}: {count} error(s), {len(issues) - count} warning(s)"
                print("\n".join([head] + render_issues(issues)))
            return 1 if errors else 0
        if args.command == "generate":
            payload, warnings = build(args.key, args.url, args.name, args.city,
                                      args.amount, args.txid, args.description)
            for warning in warnings: print(f"warning: {warning}", file=sys.stderr)
            dump({"payload": payload, "warnings": warnings}) if args.json else print(payload)
            return 0
        report = audit(read_input(args.file, split=True))
        dump(report) if args.json else print(render_audit(report))
        return 1 if report["invalid"] else 0
    except (OSError, ValueError) as error:  # Expected failures: no traceback.
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
