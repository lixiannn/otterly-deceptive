"""Deterministic tests for the local evaluation setup tooling."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from types import SimpleNamespace


EVALUATION_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(EVALUATION_DIR))

import dvwa_bootstrap  # noqa: E402
import dvwa_openapi  # noqa: E402
import state  # noqa: E402


class StateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_dvwa_env_preserves_credentials_and_uses_pinned_refs(self) -> None:
        path = self.root / "dvwa.env"
        state.write_atomic(
            path,
            "DVWA_DB_PASSWORD=existing-db\nDVWA_DB_ROOT_PASSWORD=existing-root\n",
            0o600,
        )
        args = SimpleNamespace(
            output=str(path),
            dvwa_image_ref="ghcr.io/digininja/dvwa@sha256:" + "c" * 64,
            mariadb_image_ref="docker.io/library/mariadb@sha256:" + "d" * 64,
        )

        state.ensure_dvwa_env(args)
        values = state.read_env(path)
        self.assertEqual(values["DVWA_DB_PASSWORD"], "existing-db")
        self.assertEqual(values["DVWA_DB_ROOT_PASSWORD"], "existing-root")
        self.assertEqual(values["DVWA_IMAGE_REF"], args.dvwa_image_ref)
        self.assertEqual(values["MARIADB_IMAGE_REF"], args.mariadb_image_ref)
        self.assertNotIn("OPENROUTER", path.read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_record_and_get_version_round_trip(self) -> None:
        path = self.root / "versions.json"
        state.record_version(
            SimpleNamespace(
                file=str(path),
                component="strix",
                values=["release=v1.8.1", "model=openrouter/deepseek/test"],
            )
        )
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            state.get_version(
                SimpleNamespace(file=str(path), component="strix", key="model")
            )
        self.assertEqual(buffer.getvalue().strip(), "openrouter/deepseek/test")


class OpenAPIParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def write(self, relative: str, content: str = "<?php\n") -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_parse_api_operations_reads_paths_parameters_and_bodies(self) -> None:
        controller = textwrap.dedent(
            """\
            <?php
            namespace Src;
            use OpenApi\\Attributes as OAT;
            class ItemController
            {
                #[OAT\\Get(
                    path: '/vulnerabilities/api/v2/items/{id}',
                    operationId: 'getItem',
                    parameters: [
                        new OAT\\Parameter(
                            name: 'id',
                            in: 'path',
                            required: true,
                            schema: new OAT\\Schema(type: 'integer')
                        ),
                    ],
                    responses: [
                        new OAT\\Response(response: 200),
                        new OAT\\Response(response: 404),
                    ]
                )]
                public function get() {}

                #[OAT\\Post(
                    path: '/vulnerabilities/api/v2/items',
                    operationId: 'createItem',
                    parameters: [
                        new OAT\\RequestBody(
                            required: true,
                            content: new OAT\\MediaType(
                                mediaType: 'application/json',
                                schema: new OAT\\Schema(type: 'object')
                            )
                        ),
                    ],
                    responses: [new OAT\\Response(response: 201)]
                )]
                public function create() {}
            }
            """
        )
        self.write("vulnerabilities/api/src/ItemController.php", controller)

        operations = dvwa_openapi.parse_api_operations(self.root)
        by_id = {item["operation_id"]: item for item in operations}
        self.assertEqual(set(by_id), {"getItem", "createItem"})

        get = by_id["getItem"]
        self.assertEqual(get["method"], "get")
        self.assertEqual(get["path"], "/vulnerabilities/api/v2/items/{id}")
        self.assertEqual(get["parameters"][0]["name"], "id")
        self.assertEqual(get["parameters"][0]["in"], "path")
        self.assertTrue(get["parameters"][0]["required"])
        self.assertEqual(get["parameters"][0]["schema"], {"type": "integer"})
        self.assertEqual(sorted(get["responses"]), ["200", "404"])

        post = by_id["createItem"]
        self.assertEqual(post["method"], "post")
        self.assertEqual(
            post["request_body"]["content"]["application/json"]["schema"]["type"],
            "object",
        )
        self.assertEqual(sorted(post["responses"]), ["201"])

    def test_source_inventory_classifies_routes_auxiliary_and_api(self) -> None:
        for relative in [
            "login.php",
            "vulnerabilities/brute/index.php",
            "vulnerabilities/brute/help/help.php",
            "vulnerabilities/view_help.php",
            "phpinfo.php",
            "config/config.inc.php",
            "dvwa/includes/foo.php",
            "vulnerabilities/api/vendor/autoload.php",
            "vulnerabilities/api/src/ItemController.php",
        ]:
            self.write(relative)

        inventory = dvwa_openapi.source_inventory(self.root)
        self.assertIn("/login.php", inventory["routes"])
        self.assertIn("/vulnerabilities/brute/index.php", inventory["routes"])
        self.assertNotIn("/config/config.inc.php", inventory["routes"])
        self.assertNotIn("/dvwa/includes/foo.php", inventory["routes"])
        self.assertNotIn("/vulnerabilities/api/vendor/autoload.php", inventory["routes"])
        self.assertNotIn("/vulnerabilities/api/src/ItemController.php", inventory["routes"])
        auxiliary = {item["path"] for item in inventory["auxiliary"]}
        self.assertEqual(
            auxiliary,
            {
                "/phpinfo.php",
                "/vulnerabilities/brute/help/help.php",
                "/vulnerabilities/view_help.php",
            },
        )

    def test_validate_inventories_detects_missing_operations_and_leaked_auxiliary(self) -> None:
        source = {
            "routes": {"/a.php": {"source": "a.php", "methods": ["get"]}},
            "auxiliary": [{"path": "/help.php", "source": "help.php"}],
            "api": [{"method": "get", "path": "/vulnerabilities/api/v2/a"}],
        }
        observed = {
            "routes": {"/b.php": {"methods": {"get": {"status": 200}}}},
        }
        spec = {
            "paths": {
                "/a.php": {"get": {}},
                "/b.php": {"get": {}},
                "/vulnerabilities/api/v2/a": {"get": {}},
            }
        }
        dvwa_openapi.validate_inventories(spec, source, observed)

        missing_spec = {"paths": {"/a.php": {"get": {}}}}
        with self.assertRaisesRegex(RuntimeError, "missing source or observed operations"):
            dvwa_openapi.validate_inventories(missing_spec, source, observed)

        leaked_spec = {"paths": {**spec["paths"], "/help.php": {"get": {}}}}
        with self.assertRaisesRegex(RuntimeError, "auxiliary routes must not appear"):
            dvwa_openapi.validate_inventories(leaked_spec, source, observed)

    def test_crawl_and_client_helpers_refuse_non_loopback_targets(self) -> None:
        base = "http://127.0.0.1:4280"
        self.assertEqual(dvwa_bootstrap.loopback_url(base + "/"), base)
        with self.assertRaises(ValueError):
            dvwa_bootstrap.loopback_url("http://example.com")
        with self.assertRaises(ValueError):
            dvwa_bootstrap.loopback_url("https://127.0.0.1:4280")
        self.assertIsNone(
            dvwa_openapi.normalize_target(base, base + "/index.php", "https://example.com/")
        )
        self.assertIsNone(
            dvwa_openapi.normalize_target(
                base, base + "/index.php", "http://127.0.0.1.evil.example/"
            )
        )


class CommittedContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract_dir = REPO_ROOT / "evaluation" / "dvwa"
        cls.spec_path = cls.contract_dir / "openapi.json"
        cls.spec = json.loads(cls.spec_path.read_text(encoding="utf-8"))
        cls.auxiliary = json.loads(
            (cls.contract_dir / "auxiliary-routes.json").read_text(encoding="utf-8")
        )
        cls.checksum = (cls.contract_dir / "openapi.sha256").read_text(
            encoding="utf-8"
        ).strip()

    def test_contract_is_loopback_and_checksum_matches(self) -> None:
        self.assertEqual(self.spec["openapi"], "3.2.1")
        for server in self.spec["servers"]:
            self.assertIn("127.0.0.1", server["url"])
        expected = hashlib.sha256(self.spec_path.read_bytes()).hexdigest()
        self.assertEqual(self.checksum, f"{expected}  openapi.json")

    def test_operations_have_unique_ids_responses_and_evidence(self) -> None:
        operations = []
        for path, path_item in self.spec["paths"].items():
            self.assertTrue(path.startswith("/"), path)
            for method in {"get", "post", "put", "patch", "delete"}:
                if method in path_item:
                    operations.append((method, path, path_item[method]))
        self.assertGreaterEqual(len(operations), 50)

        identifiers = [operation["operationId"] for _, _, operation in operations]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        for _, _, operation in operations:
            self.assertTrue(operation["responses"])
            self.assertIn("x-ground-truth-evidence", operation)

    def test_security_requirements_reference_defined_schemes(self) -> None:
        schemes = self.spec["components"]["securitySchemes"]
        self.assertIn("phpSessionCookie", schemes)
        self.assertIn("dvwaBearer", schemes)
        for path_item in self.spec["paths"].values():
            for method in {"get", "post", "put", "patch", "delete"}:
                operation = path_item.get(method)
                if not operation:
                    continue
                for requirement in operation.get("security", []):
                    for scheme in requirement:
                        self.assertIn(scheme, schemes)

    def test_auxiliary_routes_are_disjoint_from_contract_paths(self) -> None:
        auxiliary_paths = {item["path"] for item in self.auxiliary["routes"]}
        self.assertTrue(auxiliary_paths)
        self.assertFalse(auxiliary_paths & set(self.spec["paths"]))


class ConfigurationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config_text = (REPO_ROOT / "scripts" / "evaluation" / "config.sh").read_text(
            encoding="utf-8"
        )
        cls.setup_text = (REPO_ROOT / "scripts" / "evaluation" / "setup.sh").read_text(
            encoding="utf-8"
        )
        cls.dvwa_compose = (REPO_ROOT / "evaluation" / "dvwa" / "compose.yml").read_text(
            encoding="utf-8"
        )
    def config_value(self, name: str) -> str:
        match = re.search(rf'^{name}="([^"]*)"$', self.config_text, re.MULTILINE)
        self.assertIsNotNone(match, f"missing {name} in config.sh")
        assert match is not None
        return match.group(1)

    def test_upstream_repositories_and_commits_are_pinned(self) -> None:
        self.assertEqual(
            self.config_value("DVWA_REPO_URL"),
            "https://github.com/digininja/DVWA.git",
        )
        self.assertEqual(
            self.config_value("STRIX_COMMIT"),
            "0ac7e0ee646a00a29edbd771ef265141e39dc207",
        )
        for name in ("DVWA_COMMIT", "STRIX_COMMIT"):
            self.assertRegex(self.config_value(name), r"^[0-9a-f]{40}$")

    def test_strix_model_configuration_matches(self) -> None:
        model = self.config_value("OPENROUTER_MODEL")
        self.assertTrue(model.startswith("deepseek/"))
        self.assertEqual(self.config_value("OPENROUTER_BASE_URL"), "https://openrouter.ai/api/v1")
        self.assertIn('STRIX_MODEL="openrouter/$OPENROUTER_MODEL"', self.config_text)
        self.assertIn('--model "$OPENROUTER_MODEL"', self.setup_text)
        self.assertIn('export STRIX_LLM="$STRIX_MODEL"', self.setup_text)

    def test_dvwa_compose_binds_loopback_only_and_sets_fixed_security_level(self) -> None:
        self.assertIn("127.0.0.1:${DVWA_PORT:-4280}:80", self.dvwa_compose)
        self.assertNotIn("0.0.0.0", self.dvwa_compose)
        self.assertNotRegex(self.dvwa_compose, r"^\s*-\s*\"?4280:80\"?$")
        self.assertIn("DEFAULT_SECURITY_LEVEL: low", self.dvwa_compose)
        self.assertIn("${DVWA_IMAGE_REF:?", self.dvwa_compose)
        self.assertIn("${MARIADB_IMAGE_REF:?", self.dvwa_compose)

    def test_dvwa_instances_use_separate_loopback_ports_and_projects(self) -> None:
        self.assertIn("DVWA_INSTANCES=(baseline baseline2)", self.config_text)
        for instance, port in (
            ("baseline", "4280"),
            ("baseline2", "4281"),
        ):
            self.assertRegex(self.config_text, rf"{instance}\) printf '{port}'")
        self.assertIn('DVWA_PORT="$port" docker compose', self.config_text)
        self.assertIn("compose_dvwa_instance \"$instance\" up -d", self.setup_text)

    def test_setup_avoids_sourcing_secret_files_or_embedding_keys(self) -> None:
        self.assertNotIn('source "$OPENROUTER_SECRET_FILE"', self.setup_text)
        self.assertNotIn("sk-or-", self.setup_text)
        self.assertNotIn("sk-or-", self.config_text)
        self.assertIn("LLM_API_KEY", self.setup_text)
        self.assertIn("sed -n 's/^OPENROUTER_API_KEY=//p'", self.setup_text)


if __name__ == "__main__":
    unittest.main()
