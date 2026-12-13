from django.test import TestCase
from .scoring import score_ioc
from .views import detect_type


class ScoringTests(TestCase):
    def test_clean_ip_is_benign(self):
        results = {
            "abuseipdb": {"data": {"abuseConfidenceScore": 0}},
            "virustotal": {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0}}}},
            "otx": {"pulse_info": {"count": 0}},
        }
        out = score_ioc(results)
        self.assertEqual(out["verdict"], "benign")
        self.assertEqual(out["score"], 0)

    def test_bad_ip_is_malicious(self):
        results = {
            "abuseipdb": {"data": {"abuseConfidenceScore": 100}},
            "virustotal": {"data": {"attributes": {"last_analysis_stats": {"malicious": 10, "suspicious": 0}}}},
            "otx": {"pulse_info": {"count": 8}},
        }
        out = score_ioc(results)
        self.assertEqual(out["verdict"], "malicious")
        self.assertEqual(out["score"], 100)

    def test_borderline_is_suspicious(self):
        results = {
            "virustotal": {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "suspicious": 0}}}},
            "otx": {"pulse_info": {"count": 0}},
        }
        out = score_ioc(results)
        self.assertEqual(out["verdict"], "suspicious")

    def test_source_errors_do_not_crash(self):
        results = {
            "abuseipdb": {"error": "timeout"},
            "virustotal": {"error": "429"},
            "otx": {"error": "403"},
        }
        out = score_ioc(results)
        self.assertEqual(out["verdict"], "benign")


class DetectTypeTests(TestCase):
    def test_ip(self):
        self.assertEqual(detect_type("8.8.8.8"), "ip")

    def test_domain(self):
        self.assertEqual(detect_type("example.com"), "domain")

    def test_hash(self):
        self.assertEqual(detect_type("a" * 64), "hash")

    def test_invalid(self):
        self.assertIsNone(detect_type("hello"))