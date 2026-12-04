import unittest
from unittest.mock import patch
from app.services.code_review_service import static_findings, secret_markers, review_code


class TestCodeReview(unittest.TestCase):
    def test_static_line_number(self):
        items = static_findings("print('hello')\neval(user_input)", "python")
        self.assertEqual(items[0].line, 2)
        self.assertEqual(items[0].status, "confirmed_by_static_rule")

    def test_detect_sensitive_input(self):
        self.assertTrue(secret_markers('api_key = "123456789abcdef"'))

    def test_no_fabricated_finding(self):
        self.assertEqual(static_findings("print('hola')", "python"), [])

    @patch("app.services.code_review_service.httpx.Client")
    def test_fallback_when_ollama_unavailable(self, mock_client):
        import httpx
        mock_client.return_value.__enter__.return_value.post.side_effect = httpx.ConnectError("offline")
        result = review_code("eval(user_input)", "python")
        self.assertEqual(result.engine, "static_only")
        self.assertEqual(len(result.findings), 1)
