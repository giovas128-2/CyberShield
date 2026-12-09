"""Pruebas de CyberShield AI 2.0: estructura pasiva y reglas explicables."""
import io
import json
import unittest
import zipfile

from app.services.intelligence.code_review import scan_sources
from app.services.intelligence.archive_review import analyze_zip
from app.services.intelligence.project_structure import build_project_map


class ProjectStructureTests(unittest.TestCase):
    def test_python_symbols_and_finding_location(self):
        code = "def login(user):\n    return eval(user)\n\nclass Api:\n    async def verify(self):\n        return True\n"
        scan = scan_sources([{"path": "app/auth.py", "content": code}])
        structure = scan["project_map"]
        self.assertEqual(structure["files_indexed"], 1)
        self.assertEqual(structure["languages"][0]["name"], "Python")
        one = structure["files"][0]
        self.assertEqual(one["folder"], "app")
        self.assertEqual(one["symbol_extraction"], "python_ast")
        self.assertEqual([x["name"] for x in one["symbols"]], ["login", "Api", "verify"])
        self.assertEqual(one["findings_count"], 1)
        self.assertEqual(one["symbols"][0]["line"], 1)
        self.assertNotIn("eval(user)", json.dumps(structure))

    def test_typescript_heuristic_not_code_execution(self):
        data = scan_sources([{"path": "src/ui.tsx", "content":
            "export function App() { return true; }\n"
            "export class Panel {}\n"
            "const loadData = async () => 10;\n"
        }])
        item = data["project_map"]["files"][0]
        self.assertEqual(item["symbol_extraction"], "javascript_heuristic")
        self.assertEqual([x["name"] for x in item["symbols"]], ["App", "Panel", "loadData"])

    def test_php_java_ruby_go_symbols_are_heuristic(self):
        examples = [
            ("includes/analitica.php",
             "<?php\nfunction filtrosGraficas(array $in): array {\n return $in;\n}\n"
             "function datosGraficas(PDO $db, array $f): array {\n return [];\n}\n",
             ["filtrosGraficas", "datosGraficas"]),
            ("src/Controller.java",
             "public class Controller {\npublic void cargarUsuario() {}\n}\n",
             ["Controller", "cargarUsuario"]),
            ("lib/orders.rb", "class Orders\n def cerrar_pedido(id)\n end\nend\n",
             ["Orders", "cerrar_pedido"]),
            ("src/server.go", "type Server struct{}\nfunc (s *Server) ServeHTTP() {}\n",
             ["Server", "ServeHTTP"]),
        ]
        for path, content, expected in examples:
            with self.subTest(path=path):
                scan = scan_sources([{"path": path, "content": content}])
                mapped = scan["project_map"]["files"][0]
                self.assertEqual(mapped["symbol_extraction"], "language_heuristic")
                self.assertEqual([x["name"] for x in mapped["symbols"]], expected)
                self.assertNotIn("return []", json.dumps(scan["project_map"]))

    def test_syntax_error_yields_no_symbols_not_crash(self):
        data = scan_sources([{"path": "broken.py", "content": "def ():\n    pass\n"}])
        self.assertEqual(data["project_map"]["files"][0]["symbol_extraction"],
                         "python_syntax_not_parsed")

    def test_risky_deserialization_and_hash_patterns(self):
        data = scan_sources([{"path": "src/security.py",
                             "content": "item = pickle.loads(blob)\nchecksum = hashlib.md5(raw)\n"}])
        self.assertEqual({x["rule"] for x in data["findings"]}, {"CS-CODE-09", "CS-CODE-10"})
        self.assertEqual(data["findings_total"], 2)
        self.assertTrue(all(x["verification"] == "unverified" for x in data["findings"]))

    def test_no_secret_values_in_project_map(self):
        code = "api_key = 'dummysecretTOKENEXAMPLE012345'\ndef check():\n    return True\n"
        data = build_project_map([{"path": "src/private.py", "content": code}], [])
        self.assertNotIn("dummysecretTOKENEXAMPLE012345", json.dumps(data))
        self.assertEqual(data["files"][0]["symbols"][0]["name"], "check")

    def test_zip_batches_have_single_project_map(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for i in range(25):
                archive.writestr(f"app/src/a{i}.py", "def f():\n    pass\n")
        scan, _ = analyze_zip(buffer.getvalue())
        self.assertEqual(scan["project_map"]["files_indexed"], 25)
        self.assertEqual(scan["project_map"]["languages"][0]["files"], 25)
        self.assertEqual(scan["files_scanned"], 25)

    def test_prevalidates_files_even_when_findings_are_limited(self):
        files = [{"path": "many.py", "content": "eval(value)\n" * 100},
                 {"path": "../unsafe.py", "content": "print('ignored')"}]
        with self.assertRaises(ValueError):
            scan_sources(files)

    def test_rejects_windows_absolute_paths(self):
        from app.services.intelligence.code_review import is_allowed
        self.assertFalse(is_allowed(r"C:\\Users\\user\\app.py"))
        self.assertFalse(is_allowed("src//app.py"))

    def test_limit_does_not_claim_all_files_scanned(self):
        files = [{"path": "many.py", "content": "eval(value)\n" * 100},
                 {"path": "untouched.py", "content": "print('ok')"}]
        scan = scan_sources(files)
        self.assertTrue(scan["findings_limited"])
        self.assertEqual(scan["files_scanned"], 1)
        self.assertEqual(scan["project_map"]["files_indexed"], 1)
        self.assertEqual(scan["findings_total"], 100)


if __name__ == "__main__":
    unittest.main()
