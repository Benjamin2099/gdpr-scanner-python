import unittest
from pathlib import Path
import tempfile, os
from app.scanner import GDPRScanner
from app.config import load_config

class TestGDPRScanner(unittest.TestCase):
    def setUp(self):
        self.settings = load_config('config.yaml')
        self.scanner = GDPRScanner(settings=self.settings)
        self.test_text = """
        Herr Max Mustermann
        E-Mail: test@example.com
        Telefon: +49 123 456789
        IBAN: DE89370400440532013000
        Geburt: 15.03.1985
        """

    def test_email_detection(self):
        findings = self.scanner.scan_text("Kontakt: test@example.com", "test")
        email_findings = [f for f in findings if f['type'] == 'E-Mail-Adresse']
        self.assertEqual(len(email_findings), 1)
        self.assertEqual(email_findings[0]['value'], 'test@example.com')

    def test_phone_detection(self):
        findings = self.scanner.scan_text("Telefon: +49 123 456789", "test")
        phone_findings = [f for f in findings if 'Telefon' in f['type']]
        self.assertEqual(len(phone_findings), 1)

    def test_iban_detection(self):
        findings = self.scanner.scan_text("IBAN: DE89370400440532013000", "test")
        iban_findings = [f for f in findings if f['type'] == 'IBAN']
        self.assertEqual(len(iban_findings), 1)
        self.assertEqual(iban_findings[0]['risk_level'], 'high')

    def test_name_detection(self):
        findings = self.scanner.scan_text("Herr Max Mustermann", "test")
        name_findings = [f for f in findings if 'Name' in f['type']]
        self.assertEqual(len(name_findings), 1)

    def test_masking(self):
        findings = self.scanner.scan_text("test@example.com", "test")
        masked = findings[0]['masked_value']
        self.assertNotEqual(masked, 'test@example.com')
        self.assertTrue('***' in masked)

    def test_file_scanning(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write(self.test_text)
            temp_path = Path(f.name)
        try:
            findings = self.scanner.scan_file(temp_path)
            self.assertTrue(len(findings) > 0)
        finally:
            os.unlink(temp_path)

if __name__ == '__main__':
    unittest.main()
