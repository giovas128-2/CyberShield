"""Pruebas rápidas de escaneo pasivo, sin red ni LLM."""
import unittest
from unittest.mock import patch

from app.services.intelligence.code_review import (
    scan_sources, is_allowed, explain_with_llm, github_public_files,
)

class CodeReviewTests(unittest.TestCase):
    def test_find_dynamic_execution(self):
        data = scan_sources([{"path": "app.py", "content": "value = eval(user_input)"}])
        self.assertEqual(data["files_scanned"], 1)
        self.assertEqual(data["findings"][0]["rule"], "CS-CODE-01")
        self.assertEqual(data["incidents_created"], 0)

    def test_sqlite_pdo_exec_is_not_dynamic_code(self):
        sample = "$database->exec('PRAGMA foreign_keys = ON');\n" + (
            "$database->exec(\n'CREATE TABLE IF NOT EXISTS users ('\n);\n"
        )
        scan = scan_sources([{"path": "backend/public/api.php", "content": sample}])
        self.assertFalse(any(f["rule"] == "CS-CODE-01" for f in scan["findings"]))

    def test_regexp_exec_is_not_dynamic_code(self):
        sample = (
            "const a = /^(\\d{4})$/.exec(task.fecha);\n"
            "const b = /^[01]\\d$/.exec(task.hora);\n"
        )
        scan = scan_sources([{"path": "src/services/localReminders.ts", "content": sample}])
        self.assertFalse(any(f["rule"] == "CS-CODE-01" for f in scan["findings"]))

    def test_delete_in_template_message_is_not_sql(self):
        sample = 'const message = `Delete the /' + "${exampleDir}" + ' directory`;'
        scan = scan_sources([{"path": "scripts/reset-project.js", "content": sample}])
        self.assertFalse(any(f["rule"] == "CS-CODE-03" for f in scan["findings"]))

    def test_actual_sql_concatenation_still_flagged(self):
        sql = 'sql = "SELECT * FROM users WHERE id=" + user_id'
        scan = scan_sources([{"path": "queries.py", "content": sql}])
        self.assertTrue(any(f["rule"] == "CS-CODE-03" for f in scan["findings"]))

    def test_actual_sql_delete_concatenation_still_flagged(self):
        sql = 'query = "DELETE FROM users WHERE id=" + supplied_id'
        scan = scan_sources([{"path": "queries.py", "content": sql}])
        self.assertTrue(any(f["rule"] == "CS-CODE-03" for f in scan["findings"]))

    def test_python_exec_still_flagged(self):
        scan = scan_sources([{"path": "unsafe.py", "content": "exec(user_input)"}])
        self.assertTrue(any(f["rule"] == "CS-CODE-01" for f in scan["findings"]))

    def test_php_pdo_prepared_queries_not_injection(self):
        samples = [
            "$q=$db->prepare('UPDATE productos SET stock=stock+? WHERE id=?')->execute([$cantidad,$id]);",
            "if(isset($_GET['editar'])) {$q=$conexion->prepare('SELECT id,nombre FROM empleados WHERE id=?');$q->execute([(int)$_GET['editar']]);}",
            "try{$q=dbTienda()->prepare('SELECT id,producto FROM productos WHERE id=?');$q->execute([(int)($_GET['id']??0)]);}",
            "$q=$conexion->prepare('SELECT id,producto FROM productos WHERE id=?'); $q->execute([(int)$_GET['editar']]);",
        ]
        scan = scan_sources([{"path": "includes/comercio.php", "content": "\n".join(samples)}])
        self.assertFalse(any(f["rule"] == "CS-CODE-03" for f in scan["findings"]))

    def test_php_actual_concatenation_is_still_flagged(self):
        sql = "$query = 'SELECT id FROM usuarios WHERE id=' . $id;"
        scan = scan_sources([{"path": "query.php", "content": sql}])
        self.assertTrue(any(f["rule"] == "CS-CODE-03" for f in scan["findings"]))

    def test_js_sql_interpolation_is_still_flagged(self):
        sql = "const query = \x60SELECT id FROM users WHERE id=\${id}\x60;"
        scan = scan_sources([{"path": "query.ts", "content": sql}])
        self.assertTrue(any(f["rule"] == "CS-CODE-03" for f in scan["findings"]))

    def test_python_fstring_sql_is_still_flagged(self):
        sql = 'query = f"SELECT id FROM users WHERE id={id}"'
        scan = scan_sources([{"path": "query.py", "content": sql}])
        self.assertTrue(any(f["rule"] == "CS-CODE-03" for f in scan["findings"]))

    def test_sql_dynamic_variable_is_review_not_confirmed_injection(self):
        sample = (
            '$w = implode(" AND ", $where);' + "\n" +
            '$logs = $fetch("SELECT origen, cuenta_id FROM movimientos WHERE $w", []);'
        )
        scan = scan_sources([{"path": "includes/analitica.php", "content": sample}])
        matches = [f for f in scan["findings"] if f["rule"] == "CS-CODE-03"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["severity"], "medium")
        self.assertEqual(matches[0]["risk_evidence"], "dynamic_fragment_origin_unknown")
        self.assertEqual(matches[0]["verification"], "unverified")
        self.assertIn("no prueba", matches[0]["evidence"])

    def test_direct_php_superglobal_query_still_high(self):
        sample = '$query = "SELECT id FROM usuarios WHERE id=" . $_GET["id"];'
        scan = scan_sources([{"path": "query.php", "content": sample}])
        findings = [f for f in scan["findings"] if f["rule"] == "CS-CODE-03"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["risk_evidence"], "direct_request_needs_verification")

    def test_advisor_downgrades_unverified_sql_fragment(self):
        from app.services.intelligence.project_advisor import project_advice
        sample = '$sql = "SELECT id FROM productos WHERE $where";'
        scan = scan_sources([{"path": "includes/analitica.php", "content": sample}])
        report = project_advice(scan, scan["files"])
        rec = next(r for r in report["recommendations"] if r["id"] == "code:CS-CODE-03")
        self.assertEqual(rec["priority"], "medium")
        self.assertIn("Comprobar origen", rec["title"])

    def test_config_placeholder_is_not_a_confirmed_secret(self):
        source = "'password' => 'CAMBIA_PASSWORD_DE_EJEMPLO_123'"
        scan = scan_sources([{"path": "includes/config_local.php", "content": source}])
        finding = next(f for f in scan["findings"] if f["rule"] == "CS-CODE-07")
        self.assertEqual(finding["severity"], "low")
        self.assertEqual(finding["risk_evidence"], "placeholder_example")
        self.assertIn("no confirma", finding["evidence"])
        from app.services.intelligence.project_advisor import project_advice
        result = project_advice(scan, scan["files"])
        rec = next(x for x in result["recommendations"] if x["id"] == "code:CS-CODE-07")
        self.assertEqual(rec["priority"], "low")

    def test_non_placeholder_php_secret_still_high(self):
        source = "'password' => 'DUMMY_SECRET_NON_PLACEHOLDER_12345'"
        scan = scan_sources([{"path": "includes/config_local.php", "content": source}])
        finding = next(f for f in scan["findings"] if f["rule"] == "CS-CODE-07")
        self.assertEqual(finding["severity"], "high")

    def test_find_tls_disabled(self):
        data = scan_sources([{"path": "api.py", "content": "requests.get(url, verify=False)"}])
        self.assertTrue(any(x["cwe"] == "CWE-295" for x in data["findings"]))

    def test_no_findings_does_not_mean_safe(self):
        data = scan_sources([{"path": "safe.py", "content": "print('hello')"}])
        self.assertEqual(data["findings_total"], 0)
        self.assertIn("preliminares", data["note"])

    def test_reject_path_traversal_and_secret_files(self):
        self.assertFalse(is_allowed("../settings.py"))
        self.assertFalse(is_allowed("settings.env"))
        self.assertFalse(is_allowed("node_modules/index.js"))

    def test_reject_large_file(self):
        with self.assertRaises(ValueError):
            scan_sources([{"path": "app.py", "content": "x" * 60001}])

    def test_no_key_falls_back_to_rules(self):
        with patch.dict("os.environ", {}, clear=True):
            value = explain_with_llm({"findings": [], "files_scanned": 1}, True)
        self.assertEqual(value["mode"], "rules_only")

    def test_reject_arbitrary_urls(self):
        with self.assertRaises(ValueError):
            github_public_files("https://example.com", "repo")

if __name__ == "__main__":
    unittest.main()
