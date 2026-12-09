"""Pruebas de contexto estático sin ejecución ni servicios externos."""
import json
import unittest

from app.services.intelligence.code_review import scan_sources
from app.services.intelligence.project_context import build_project_context


class ProjectContextTests(unittest.TestCase):
    def test_imports_symbols_nearby(self):
        sources = [
            {"path": "src/a.py", "content": "import fastapi\nfrom sqlalchemy import text\ndef check(value):\n    return value\n"},
            {"path": "src/b.py", "content": "from src.a import check\n"},
        ]
        ctx = build_project_context(sources, scan_sources(sources)["project_map"])
        self.assertIn("FastAPI", ctx["technologies"])
        self.assertIn("SQLAlchemy", ctx["technologies"])
        self.assertIn("fastapi", ctx["files"][0]["imports"])
        self.assertIn("check", ctx["files"][0]["functions_or_classes"])
        self.assertIn("src/b.py", ctx["files"][0]["nearby_files"])

    def test_package_metadata_never_includes_secret_values(self):
        secret = "DUMMY_SECRET_NOT_FOR_OUTPUT_923752"
        content = json.dumps({
            "dependencies": {"react": "https://internal.example/" + secret,
                             "expo": "~55", "firebase": "^9"},
            "scripts": {"build": "echo " + secret},
            "private": {"token": secret},
        })
        ctx = build_project_context([{"path": "app/package.json", "content": content}])
        self.assertNotIn(secret, json.dumps(ctx))
        self.assertNotIn("internal.example", json.dumps(ctx))
        self.assertEqual(ctx["dependencies"], ["react", "expo", "firebase"])
        self.assertIn("Expo", ctx["technologies"])

    def test_invalid_paths_are_ignored(self):
        sources = [{"path": "../danger.py", "content": "import foo"},
                   {"path": "lib.py", "content": "import httpx"},
                   {"path": "lib.ts", "content": "import {x} from 'firebase/app'"}]
        ctx = build_project_context(sources)
        self.assertEqual(len(ctx["files"]), 2)
        self.assertIn("firebase/app", ctx["files"][1]["imports"])

    def test_limits_packages(self):
        content = json.dumps({"dependencies": {"pkg" + str(n): "^1" for n in range(40)}})
        ctx = build_project_context([{"path": "package.json", "content": content}])
        self.assertEqual(len(ctx["dependencies"]), 24)

    def test_imports_php_java_ruby_go_are_metadata_only(self):
        examples = [
            ("app.php", "<?php\nuse Acme\\Security\\Guard;\n", "Acme.Security.Guard"),
            ("app.java", "import java.util.List;\n", "java.util.List"),
            ("app.rb", "require 'active_record'\n", "active_record"),
            ("app.go", "import (\n  \"net/http\"\n  \"os\"\n)\n", "net/http"),
        ]
        for path, content, expected in examples:
            with self.subTest(path=path):
                data = build_project_context([{"path": path, "content": content}])
                self.assertIn(expected, data["files"][0]["imports"])
                self.assertNotIn("PRIVATE_PASSWORD", json.dumps(data))

    def test_no_package_no_declared_dependencies(self):
        ctx = build_project_context([{"path": "app.py", "content": "import requests"}])
        self.assertEqual(ctx["dependencies"], [])
        self.assertEqual(ctx["files"][0]["imports"], ["requests"])


if __name__ == "__main__":
    unittest.main()
