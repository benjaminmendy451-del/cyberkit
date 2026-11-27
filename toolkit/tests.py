from unittest import mock

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from . import forensics, passwords
from .models import CustodyEntry, Evidence, PasswordCheck


class ForensicsTests(TestCase):
    def test_hashes_and_mismatch(self):
        r = forensics.analyse_stream([b"%PDF-1.4 hi"], "fake.png")
        self.assertTrue(r["extension_mismatch"])
        self.assertEqual(r["file_type"], "PDF document")

    def test_clean_file(self):
        self.assertFalse(forensics.analyse_stream([b"%PDF-1.4 hi"], "ok.pdf")["extension_mismatch"])


class PasswordTests(TestCase):
    def test_common_is_weak(self):
        self.assertEqual(passwords.strength("password")["score"], 0)

    def test_long_is_strong(self):
        self.assertGreaterEqual(passwords.strength("correct-Horse-battery-9staple!")["score"], 3)

    def test_kanonymity_only_sends_prefix(self):
        sent = []
        prefix, suffix = passwords.sha1_prefix_suffix("password")
        def fake(p):
            sent.append(p); return f"{suffix}:42"
        self.assertEqual(passwords.breach_count("password", fake), 42)
        self.assertEqual(sent, ["5BAA6"])

    def test_lookup_failure_is_none(self):
        def boom(p): raise OSError
        self.assertIsNone(passwords.breach_count("x", boom))


class ViewTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("examiner", password="Str0ng-pass-123")
        self.client.login(username="examiner", password="Str0ng-pass-123")

    def upload(self, data=b"hello evidence", name="a.txt"):
        return self.client.post(reverse("evidence_add"), {
            "case_id": "case-1", "notes": "", "file": SimpleUploadedFile(name, data)})

    def test_login_required(self):
        self.client.logout()
        self.assertEqual(self.client.get(reverse("dashboard")).status_code, 302)

    def test_upload_creates_evidence_and_custody(self):
        self.upload()
        e = Evidence.objects.get()
        self.assertEqual(e.case_id, "CASE-1")
        self.assertEqual(e.custody.count(), 1)
        self.assertTrue(e.verify_chain())

    def test_verify_match_and_mismatch(self):
        self.upload()
        e = Evidence.objects.get()
        url = reverse("evidence_detail", args=[e.pk])
        self.client.post(url, {"file": SimpleUploadedFile("a.txt", b"hello evidence")})
        self.client.post(url, {"file": SimpleUploadedFile("a.txt", b"changed")})
        actions = list(e.custody.values_list("action", flat=True))
        self.assertIn("Integrity verified: MATCH", actions)
        self.assertIn("Integrity verified: MISMATCH", actions)

    def test_tampered_log_detected(self):
        self.upload()
        e = Evidence.objects.get()
        CustodyEntry.objects.filter(evidence=e).update(note="edited by attacker")
        self.assertFalse(e.verify_chain())

    def test_report_download(self):
        self.upload()
        e = Evidence.objects.get()
        r = self.client.get(reverse("evidence_report", args=[e.pk]))
        self.assertIn(e.sha256, r.content.decode())

    def test_password_not_stored(self):
        with mock.patch("toolkit.passwords.fetch_range", return_value=""):
            r = self.client.post(reverse("password_check"), {"password": "Zx9!unique-secret-pw"})
        self.assertEqual(r.status_code, 200)
        c = PasswordCheck.objects.get()
        self.assertEqual(c.length, 19)
        self.assertNotIn("unique-secret", str(c.__dict__))
