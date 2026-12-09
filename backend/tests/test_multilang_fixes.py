"""Prueba de catálogo de patrones multilenguaje, sin ejecutar muestras."""
import unittest
from app.services.intelligence.multilang_fixes import (
    secure_reference_for, actionable_guidance, ACTIONS,
)


class MultilangFixesTests(unittest.TestCase):
    def test_sql_supports_major_backend_languages(self):
        for path in ("query.php", "query.py", "query.js", "query.ts",
                     "query.tsx", "query.java", "query.rb", "query.go"):
            with self.subTest(path=path):
                item = secure_reference_for(path, "CS-CODE-03")
                self.assertIsNotNone(item)
                self.assertIn("NO PARCHE", item["condition"])
                self.assertTrue(item["code"])

    def test_motoshop_php_pattern_uses_allowlist_and_pdo(self):
        sample = secure_reference_for("includes/analitica.php", "CS-CODE-03")
        self.assertIn("prepare($sql)", sample["code"])
        self.assertIn("execute($valores)", sample["code"])
        self.assertIn("NO reemplaces", sample["condition"])

    def test_react_does_not_put_secrets_in_frontend(self):
        sample = secure_reference_for("App.tsx", "CS-CODE-06")
        self.assertIn("NO código frontend", sample["code"])
        self.assertIn("backend", sample["condition"])

    def test_example_only_for_supported_contexts(self):
        self.assertIsNone(secure_reference_for("Controller.java", "CS-CODE-01"))
        self.assertIsNone(secure_reference_for("script.unknown", "CS-CODE-03"))

    def test_all_rules_have_action_and_test(self):
        self.assertEqual(len(ACTIONS), 10)
        for rule in ACTIONS:
            result = actionable_guidance(rule, "PHP")
            self.assertEqual(len(result["steps"]), 3)
            self.assertEqual(len(result["tests"]), 2)


if __name__ == "__main__":
    unittest.main()
