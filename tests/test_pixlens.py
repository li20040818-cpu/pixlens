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
