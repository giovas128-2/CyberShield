"""Pruebas aisladas del análisis local de proyectos. No requieren Ollama ni base de datos."""
import io
import json
import unittest
import zipfile
from unittest.mock import patch

from app.services.intelligence.archive_review import analyze_zip, review_zip_with_ai
from app.services.intelligence.local_code_explanation import _samples, review_sources_with_local_ai


class LocalProjectReviewTests(unittest.TestCase):
    @staticmethod
    def demo_zip():
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("Demo/includes/config.php", "<?php\nreturn ['password' => 'TESTEJEMPLO12345', 'permitir_password_texto' => true];")
            archive.writestr("Demo/components/verificarUsuario.php",
                "<?php\n$coincide = hash_equals($guardada, $contrasena);\n")
            archive.writestr("Demo/.git/config", "[remote \"origin\"]\nurl=https://example.invalid\n")
        return stream.getvalue()

    def test_php_patterns_detected_without_disclosing_values(self):
        scan, sources = analyze_zip(self.demo_zip())
        self.assertEqual(scan["files_scanned"], 2)
        rules = {finding["rule"] for finding in scan["findings"]}
        self.assertIn("CS-CODE-07", rules)
        self.assertIn("CS-CODE-08", rules)
        self.assertNotIn("TESTEJEMPLO12345", json.dumps(scan))
        samples = _samples(scan, sources)
        self.assertTrue(all("config.php" not in item["archivo"] for item in samples))
        self.assertTrue(all("TESTEJEMPLO12345" not in item["fragmento"] for item in samples))

    def test_ai_is_optional(self):
        scan, sources = analyze_zip(self.demo_zip())
        result = review_zip_with_ai(scan, sources, False)
        self.assertEqual(result["mode"], "rules_only")

    @patch("app.services.intelligence.local_code_explanation._call_local")
    @patch("app.services.intelligence.local_code_explanation._model", return_value="qwen3:1.7b")
    @patch("app.services.intelligence.local_code_explanation.local_ai_status", return_value={"available": True})
    @patch("app.services.intelligence.local_code_explanation._enabled", return_value=True)
    def test_local_ollama_sections(self, _enabled, _status, _model, call):
        call.return_value = {"response": json.dumps({
            "summary": "Revisar el flujo de autenticación.",
            "sections": [
                {"title": "Riesgo", "explanation": "Es necesario verificar la comparación heredada y la fuente de credenciales antes de decidir cambios."},
                {"title": "Protección", "explanation": "Configurar la migración de contraseñas al esquema hash existente y confirmar con cuentas de laboratorio."},
            ],
        })}
        scan, sources = analyze_zip(self.demo_zip())
        result = review_sources_with_local_ai(scan, sources, True)
        self.assertEqual(result["mode"], "ollama_local_code")
        self.assertEqual(len(result["sections"]), 2)
        self.assertLessEqual(scan["ai_files_sampled"], 5)
        args, kwargs = call.call_args
        self.assertEqual(args[1], "/api/generate")
        self.assertEqual(kwargs["body"]["model"], "qwen3:1.7b")
        self.assertFalse(kwargs["body"]["think"])
