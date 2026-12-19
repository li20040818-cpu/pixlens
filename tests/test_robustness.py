"""Mass robustness tests: no hostile input may crash PixLens.

Every mutant must end as structured issues and exit code 0/1/2, never a
traceback. All payloads are fictitious, derived from the golden ones.
"""
import contextlib
import io
import os
import random
import string
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pixlens
from tests.test_pixlens import STATIC, DYNAMIC

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def exercise(payload):
    """Run the full read path; any exception here is a crash bug."""
    issues, fields = pixlens.validate(payload)
    pixlens.summarize(fields)
    pixlens.summarize(fields, show_key=True)
    pixlens.tree(fields)
    pixlens.render_decode(issues, fields)
    pixlens.render_issues(issues)
    return issues


def mutants(payload):
    """Deterministic dense mutations: replace, delete, insert per position."""
    for pos in range(len(payload)):
        for char in "0A \x00é":
            if payload[pos] != char:
                yield payload[:pos] + char + payload[pos + 1:]
        yield payload[:pos] + payload[pos + 1:]          # deletion
        yield payload[:pos] + "0" + payload[pos:]        # insertion
    for cut in range(len(payload) + 1):                  # every truncation
        yield payload[:cut]


class TestMutationSweep(unittest.TestCase):
    def test_no_mutant_crashes(self):
        count = 0
        for payload in (STATIC, DYNAMIC):
            for mutant in mutants(payload):
                exercise(mutant)
                count += 1
        # Guard the sweep itself: it must stay dense, not silently shrink.
        self.assertGreater(count, 1500)

    def test_main_exit_codes_on_mutants(self):
        sample = list(mutants(STATIC))[::17] + list(mutants(DYNAMIC))[::17]
        for mutant in sample:
            for command in ("validate", "decode"):
                out, err = io.StringIO(), io.StringIO()
                try:
                    with contextlib.redirect_stdout(out), \
                            contextlib.redirect_stderr(err):
                        code = pixlens.main([command, mutant])
                except SystemExit as exit_:  # argparse usage error is fine.
                    code = exit_.code
                self.assertIn(code, (0, 1, 2), (command, mutant))
                self.assertNotIn("Traceback", out.getvalue() + err.getvalue())

    def test_random_fuzz_never_crashes(self):
        rng = random.Random(20261219)  # Fixed seed: reproducible failures.
        alphabet = string.digits * 4 + string.ascii_letters + " .@-+*/\x01\x7fé"
        for _ in range(3000):
            size = rng.randrange(0, 220)
            exercise("".join(rng.choice(alphabet) for _ in range(size)))


class TestHostileShapes(unittest.TestCase):
    def test_lying_tlv_lengths(self):
        # Every declared length from 00 to 99 on a short value.
        for size in range(100):
            exercise(f"59{size:02d}LOJA")
            exercise(f"00020126{size:02d}0014br.gov.bcb.pix")
        exercise("2699" + "0" * 95)          # Template longer than payload.
        exercise("000201" + "5999" + "A" * 99 + "6304ABCD")

    def test_huge_and_control_inputs(self):
        for payload in ("0" * 100000, STATIC + "0" * 5000, "\x00" * 50,
                        "é" * 300, "\n".join([STATIC] * 3), " " + STATIC,
                        STATIC + " ", STATIC[:50] + "\t" + STATIC[50:]):
            issues = exercise(payload)
            self.assertTrue(any(i["level"] == "error" for i in issues), payload[:30])

    def test_audit_hostile_batch(self):
        lines = [STATIC, "", "   ", "\x00\x01", "0" * 5000, "é" * 100,
                 STATIC, DYNAMIC, "garbage", "59" * 60]
        report = pixlens.audit(lines)
        self.assertEqual(report["total"], 8)
        self.assertEqual(report["valid"], 3)
        self.assertEqual(report["duplicates"], 1)
        pixlens.render_audit(report)

    def test_build_rejects_non_ascii_description_and_url(self):
        # Generated payloads must pass PixLens' own validation.
        base = dict(name="Loja Teste", city="Recife")
        for kwargs in (dict(key="12345678909", description="olá mundo"),
                       dict(key="12345678909", description="bad\x01desc"),
                       dict(url="pix.exemplo.com.br/qr/ç"),
                       dict(url="pix.exemplo.com.br/qr/\x01")):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                pixlens.build(**{**base, **kwargs})

    def test_build_huge_inputs_raise_value_error(self):
        base = dict(name="Loja Teste", city="Recife")
        for kwargs in (dict(key="1" * 100000), dict(key="a" * 5000 + "@b.co"),
                       dict(url="pix.exemplo.com.br/" + "a" * 5000),
                       dict(key="12345678909", description="d" * 5000),
                       dict(key="12345678909", amount="9" * 5000),
                       dict(key="12345678909", name="é" * 5000, city="Recife")):
            with self.assertRaises(ValueError, msg=str(kwargs)[:60]):
                pixlens.build(**{**base, **kwargs})


class TestCliHostile(unittest.TestCase):
    def run_cli(self, *args, stdin=None):
        return subprocess.run([sys.executable, os.path.join(ROOT, "pixlens.py"), *args],
                              input=stdin, capture_output=True, timeout=30)

    def test_invalid_utf8_file_and_stdin(self):
        with tempfile.NamedTemporaryFile("wb", suffix=".txt", delete=False) as fh:
            fh.write(b"\xff\xfe\x00binary\x80\x81\n" + STATIC.encode() + b"\n")
            path = fh.name
        try:
            result = self.run_cli("audit", path)
        finally:
            os.unlink(path)
        self.assertIn(result.returncode, (1, 2))
        self.assertNotIn(b"Traceback", result.stderr)
        result = self.run_cli("validate", "-", stdin=b"\xff\xfe\x80")
        self.assertIn(result.returncode, (1, 2))
        self.assertNotIn(b"Traceback", result.stderr)

    def test_missing_and_directory_paths(self):
        for args in (("audit", "/nonexistent/payloads.txt"),
                     ("audit", ROOT),
                     ("validate", "--", "-not-a-payload")):
            result = self.run_cli(*args)
            self.assertIn(result.returncode, (1, 2), args)
            self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
