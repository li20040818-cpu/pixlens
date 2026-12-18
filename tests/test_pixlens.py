"""PixLens tests. All keys, names and documents below are fictitious."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pixlens

# Static payload with a random key; CRC computed over the body + "6304".
STATIC = ("00020126580014br.gov.bcb.pix0136123e4567-e89b-12d3-a456-426655440000"
          "5204000053039865802BR5913FULANO DE TAL6008BRASILIA62070503***63049762")
# Dynamic payload: URL instead of a key, point of initiation 12.
DYNAMIC = ("00020101021226500014br.gov.bcb.pix2528pix.exemplo.com.br/qr/abc123"
           "5204000053039865802BR5913FULANO DE TAL6008BRASILIA62070503***63044C39")


class TestCore(unittest.TestCase):
    def test_crc16_known_vector(self):
        # Standard CRC16-CCITT (init 0xFFFF) check value for "123456789".
        self.assertEqual(pixlens.crc16("123456789"), "29B1")

    def test_parse_static_fields(self):
        fields, issues = pixlens.parse_level(STATIC)
        self.assertEqual(issues, [])
        self.assertEqual([fid for fid, _, _ in fields],
                         ["00", "26", "52", "53", "58", "59", "60", "62", "63"])
        self.assertEqual(pixlens.first(fields, "59"), "FULANO DE TAL")

    def test_parse_truncated_value(self):
        fields, issues = pixlens.parse_level("5913FULANO")
        self.assertEqual(fields, [])
        self.assertEqual(issues[0]["level"], "error")
        self.assertIn("declares 13 chars", issues[0]["problem"])

    def test_parse_bad_header(self):
        _, issues = pixlens.parse_level("00XX01")
        self.assertEqual(issues[0]["level"], "error")
        self.assertIn("length at 0", issues[0]["problem"])

    def test_normalize(self):
        self.assertEqual(pixlens.normalize("  São   Paulo "), "SAO PAULO")
        self.assertEqual(pixlens.normalize("José Ávila"), "JOSE AVILA")

    def test_classify_key_types(self):
        self.assertEqual(pixlens.classify_key("12345678909"), ("cpf", None))
        self.assertEqual(pixlens.classify_key("11222333000181"), ("cnpj", None))
        self.assertEqual(pixlens.classify_key("+5511987654321"), ("phone", None))
        self.assertEqual(pixlens.classify_key("loja@exemplo.com.br"), ("email", None))
        random_key = "123e4567-e89b-12d3-a456-426655440000"
        self.assertEqual(pixlens.classify_key(random_key), ("random", None))

    def test_classify_bad_check_digits(self):
        self.assertIsNotNone(pixlens.classify_key("12345678900")[1])
        self.assertIsNotNone(pixlens.classify_key("11222333000182")[1])
        self.assertIsNotNone(pixlens.classify_key("11111111111")[1])

    def test_classify_unknown(self):
        kind, problem = pixlens.classify_key("not-a-key")
        self.assertEqual(kind, "unknown")
        self.assertIsNotNone(problem)

    def test_mask_key(self):
        self.assertEqual(pixlens.mask_key("12345678909"), "123***09")
        self.assertEqual(pixlens.mask_key("loja@exemplo.com.br"), "l***@exemplo.com.br")
        self.assertNotIn("456789", pixlens.mask_key("12345678909"))


if __name__ == "__main__":
    unittest.main()


def errors_of(payload):
    issues, _ = pixlens.validate(payload)
    return [i for i in issues if i["level"] == "error"]


def with_crc(body_without_crc):
    body = body_without_crc + "6304"
    return body + pixlens.crc16(body)


class TestValidate(unittest.TestCase):
    def test_static_valid(self):
        self.assertEqual(errors_of(STATIC), [])

    def test_dynamic_valid(self):
        self.assertEqual(errors_of(DYNAMIC), [])

    def test_tampered_payload_fails_crc(self):
        tampered = STATIC.replace("FULANO", "FULAN0")
        problems = [i["problem"] for i in errors_of(tampered)]
        self.assertTrue(any("CRC mismatch" in p for p in problems))

    def test_truncated_and_trailing(self):
        self.assertTrue(errors_of(STATIC[:-6]))
        self.assertTrue(errors_of(STATIC + "9902AB"))

    def test_missing_required_and_duplicate(self):
        missing = with_crc(STATIC.replace("5802BR", "")[:-8])
        self.assertTrue(any("required field 58" in i["problem"]
                            for i in errors_of(missing)))
        duplicate = with_crc(STATIC.replace("5802BR", "5802BR5802BR")[:-8])
        self.assertTrue(any("appears 2 times" in i["problem"]
                            for i in errors_of(duplicate)))

    def test_wrong_gui(self):
        payload = with_crc(STATIC.replace("br.gov.bcb.pix", "br.gov.bcb.piz")[:-8])
        self.assertTrue(any("GUI" in i["problem"] for i in errors_of(payload)))

    def test_key_and_url_together(self):
        account = (pixlens.tlv("00", pixlens.GUI) + pixlens.tlv("01", "12345678909")
                   + pixlens.tlv("25", "pix.exemplo.com.br/qr/abc"))
        body = "".join([pixlens.tlv("00", "01"), pixlens.tlv("26", account),
                        pixlens.tlv("52", "0000"), pixlens.tlv("53", "986"),
                        pixlens.tlv("58", "BR"), pixlens.tlv("59", "LOJA TESTE"),
                        pixlens.tlv("60", "SAO PAULO")])
        self.assertTrue(any("both a Pix key" in i["problem"]
                            for i in errors_of(with_crc(body))))

    def test_bad_amounts(self):
        for amount in ("0.00", "-1.00", "10,50", "10.999", "99999999999.99", "abc"):
            payload = with_crc(STATIC.replace("5802BR", f"54{len(amount):02d}{amount}5802BR")[:-8])
            self.assertTrue(any(i["field"] == "54" for i in errors_of(payload)), amount)

    def test_good_amount(self):
        payload = with_crc(STATIC.replace("5802BR", "540510.505802BR")[:-8])
        self.assertEqual(errors_of(payload), [])

    def test_name_too_long_and_accented(self):
        long_name = "A" * 26
        payload = with_crc(STATIC.replace("5913FULANO DE TAL", f"5926{long_name}")[:-8])
        self.assertTrue(any(i["field"] == "59" for i in errors_of(payload)))
        issues, _ = pixlens.validate(STATIC.replace("BRASILIA", "BRASÍLIA"))
        self.assertTrue(any(i["level"] == "error" for i in issues))

    def test_txid_rules(self):
        for txid, valid in (("PEDIDO123", True), ("***", True), ("", False),
                            ("A" * 26, False), ("PED-123", False)):
            additional = pixlens.tlv("05", txid)
            payload = with_crc(STATIC.replace("62070503***",
                                              pixlens.tlv("62", additional))[:-8])
            txid_errors = [i for i in errors_of(payload) if i["field"] == "62/05"]
            self.assertEqual(not txid_errors, valid, txid)

    def test_bad_key_check_digit_in_payload(self):
        payload = with_crc(STATIC.replace("0136123e4567-e89b-12d3-a456-426655440000",
                                          "011112345678900")[:-8])
        # Lengths shift, so rebuild the account template properly instead.
        account = pixlens.tlv("00", pixlens.GUI) + pixlens.tlv("01", "12345678900")
        body = "".join([pixlens.tlv("00", "01"), pixlens.tlv("26", account),
                        pixlens.tlv("52", "0000"), pixlens.tlv("53", "986"),
                        pixlens.tlv("58", "BR"), pixlens.tlv("59", "LOJA TESTE"),
                        pixlens.tlv("60", "SAO PAULO")])
        self.assertTrue(any("check digits" in i["problem"]
                            for i in errors_of(with_crc(body))))

    def test_hostile_inputs(self):
        self.assertTrue(errors_of(""))
        self.assertTrue(errors_of("0" * 5000))
        self.assertTrue(errors_of(STATIC[:20] + "\x01" + STATIC[21:]))
        self.assertTrue(errors_of(STATIC[:20] + " " + STATIC[20:]))
        self.assertTrue(errors_of("not a payload at all"))



class TestGenerate(unittest.TestCase):
    def test_round_trip_static(self):
        payload, warnings = pixlens.build(key="12345678909", name="Loja do José",
                                          city="São Paulo", amount="10.5",
                                          txid="PEDIDO123")
        self.assertEqual(errors_of(payload), [])
        issues, fields = pixlens.validate(payload)
        summary = pixlens.summarize(fields, show_key=True)
        self.assertEqual(summary["type"], "static")
        self.assertEqual(summary["receiver"], "LOJA DO JOSE")
        self.assertEqual(summary["city"], "SAO PAULO")
        self.assertEqual(summary["key"], "12345678909")
        self.assertEqual(summary["amount"], "10.50")
        self.assertEqual(summary["txid"], "PEDIDO123")
        self.assertTrue(any("normalized" in w for w in warnings))

    def test_round_trip_dynamic(self):
        payload, _ = pixlens.build(url="pix.exemplo.com.br/qr/xyz",
                                   name="Loja Teste", city="Recife")
        self.assertEqual(errors_of(payload), [])
        summary = pixlens.summarize(pixlens.validate(payload)[1])
        self.assertEqual(summary["type"], "dynamic")
        self.assertEqual(summary["url"], "pix.exemplo.com.br/qr/xyz")

    def test_generate_rejections(self):
        base = dict(name="Loja Teste", city="Recife")
        with self.assertRaises(ValueError):
            pixlens.build(**base)  # Neither key nor URL.
        with self.assertRaises(ValueError):
            pixlens.build(key="12345678909", url="pix.exemplo.com.br/qr/x", **base)
        with self.assertRaises(ValueError):
            pixlens.build(key="12345678900", **base)  # Bad CPF check digits.
        with self.assertRaises(ValueError):
            pixlens.build(key="12345678909", name="A" * 26, city="Recife")
        with self.assertRaises(ValueError):
            pixlens.build(key="12345678909", amount="10,50", **base)
        with self.assertRaises(ValueError):
            pixlens.build(key="12345678909", txid="PED-1", **base)

    def test_decode_masks_key_by_default(self):
        issues, fields = pixlens.validate(STATIC)
        text = pixlens.render_decode(issues, fields)
        self.assertNotIn("123e4567-e89b-12d3-a456-426655440000", text)
        self.assertIn("123***00", text)
        shown = pixlens.render_decode(issues, fields, show_key=True)
        self.assertIn("123e4567-e89b-12d3-a456-426655440000", shown)

    def test_decode_summary_dynamic(self):
        summary = pixlens.summarize(pixlens.validate(DYNAMIC)[1])
        self.assertEqual(summary["type"], "dynamic")
        self.assertEqual(summary["receiver"], "FULANO DE TAL")



class TestAuditAndCli(unittest.TestCase):
    def test_audit_mixed_batch(self):
        priced, _ = pixlens.build(key="12345678909", name="Loja Teste",
                                  city="Recife", amount="25.00")
        report = pixlens.audit([STATIC, "", priced, STATIC, "garbage", DYNAMIC])
        self.assertEqual(report["total"], 5)
        self.assertEqual(report["valid"], 4)
        self.assertEqual(report["invalid"], 1)
        self.assertEqual(report["duplicates"], 1)
        self.assertEqual(report["valid_amount_total"], "25.00")
        self.assertEqual(report["by_masked_key"]["123***00"], 2)
        self.assertTrue(report["frequent_errors"])

    def run_cli(self, *args, stdin=""):
        import subprocess
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return subprocess.run([sys.executable, os.path.join(root, "pixlens.py"), *args],
                              input=stdin, capture_output=True, text=True, timeout=30)

    def test_cli_exit_codes_and_json(self):
        import json
        ok = self.run_cli("validate", STATIC)
        self.assertEqual(ok.returncode, 0)
        self.assertIn("VALID", ok.stdout)
        bad = self.run_cli("validate", STATIC.replace("FULANO", "FULAN0"))
        self.assertEqual(bad.returncode, 1)
        self.assertIn("CRC mismatch", bad.stdout)
        decoded = self.run_cli("decode", "--json", STATIC)
        data = json.loads(decoded.stdout)
        self.assertTrue(data["valid"])
        self.assertEqual(data["summary"]["key"], "123***00")
        usage = self.run_cli("generate", "--name", "Loja")  # Missing --city.
        self.assertEqual(usage.returncode, 2)
        self.assertNotIn("Traceback", usage.stderr)

    def test_cli_generate_and_stdin(self):
        generated = self.run_cli("generate", "--key", "12345678909",
                                 "--name", "Loja do José", "--city", "São Paulo",
                                 "--amount", "10.50", "--txid", "PEDIDO123")
        self.assertEqual(generated.returncode, 0)
        payload = generated.stdout.strip()
        self.assertEqual(errors_of(payload), [])
        self.assertIn("normalized", generated.stderr)
        via_stdin = self.run_cli("validate", "-", stdin=payload + "\n")
        self.assertEqual(via_stdin.returncode, 0)

    def test_cli_audit_stdin(self):
        result = self.run_cli("audit", "-", stdin=STATIC + "\ngarbage\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Valid: 1", result.stdout)
        self.assertNotIn("Traceback", result.stderr)
