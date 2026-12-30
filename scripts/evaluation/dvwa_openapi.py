#!/usr/bin/env python3
"""Build and validate DVWA's evaluator-owned OpenAPI ground truth.

The generator uses pinned PHP source for route and API evidence and a bounded,
benign authenticated crawl for HTML forms, query parameters, and observed MIME
types. It deliberately does not send exploit payloads.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from dvwa_bootstrap import Client, login


EXCLUDED_PARTS = {
    ".git",
    "config",
    "dvwa",
    "external",
    "hackable",
    "vendor",
}
EXCLUDED_FILES = {
    "vulnerabilities/api/public/index.php",
}
AUXILIARY_FILES = {
    "phpinfo.php",
    "vulnerabilities/api/gen_openapi.php",
    "vulnerabilities/view_help.php",
    "vulnerabilities/view_source.php",
    "vulnerabilities/view_source_all.php",
}
STATIC_EXTENSIONS = {
    ".css",
    ".gif",
    ".ico",
    ".jpeg",
    ".jpg",
    ".js",
    ".map",
    ".png",
    ".svg",
    ".ttf",
    ".webp",
    ".woff",
    ".woff2",
    ".md",
    ".rst",
    ".txt",
    ".dist",
}
PUBLIC_WEB_PATHS = {"/index.php", "/login.php", "/logout.php", "/setup.php"}
FORM_REQUIRED_FIELDS = {"Login", "create_db", "submit", "user_token"}


@dataclass
class Form:
    action: str = ""
    method: str = "get"
    enctype: str = "application/x-www-form-urlencoded"
    fields: list[dict[str, Any]] = field(default_factory=list)


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[Form] = []
        self.links: set[str] = set()
        self.assets: set[str] = set()
        self._form: Form | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.lower(): value or "" for name, value in attrs}
        tag = tag.lower()
        if tag == "form":
            self._form = Form(
                action=values.get("action", ""),
                method=values.get("method", "get").lower(),
                enctype=values.get("enctype", "application/x-www-form-urlencoded").lower(),
            )
            self.forms.append(self._form)
            return
        if tag == "a" and values.get("href"):
            self.links.add(values["href"])
        if tag in {"script", "img"} and values.get("src"):
            self.assets.add(values["src"])
        if self._form is None or tag not in {"input", "button", "select", "textarea"}:
            return
        name = values.get("name", "")
        if not name:
            return
        field_type = values.get("type", "text" if tag == "input" else tag)
        if field_type.lower() in {"submit", "button", "reset"} and not name:
            return
        self._form.fields.append(
            {
                "name": name,
                "type": "string",
                "format": "binary" if field_type.lower() == "file" else "",
                "widget": field_type.lower(),
                "required": "required" in values or name in FORM_REQUIRED_FIELDS,
            }
        )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._form = None


def balanced_constructor(text: str, start: int | str) -> str:
    if isinstance(start, str):
        marker = text.find(start)
        if marker < 0:
            return ""
        start = marker
    opening = text.find("(", start)
    if opening < 0:
        return ""
    depth = 0
    quote = ""
    escaped = False
    for index in range(opening, len(text)):
        character = text[index]
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = ""
            continue
        if character in {"'", '"'}:
            quote = character
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                return text[opening + 1 : index]
    return ""


def constructor_calls(text: str, marker: str) -> list[str]:
    calls: list[str] = []
    position = 0
    while True:
        index = text.find(marker, position)
        if index < 0:
            return calls
        calls.append(balanced_constructor(text, index))
        position = index + len(marker)


def parse_api_operations(source_dir: Path) -> list[dict[str, Any]]:
    operations: list[dict[str, Any]] = []
    controller_dir = source_dir / "vulnerabilities" / "api" / "src"
    for path in sorted(controller_dir.glob("*Controller.php")):
        text = path.read_text(encoding="utf-8", errors="replace")
        pattern = re.compile(r"#\[OAT\\(Get|Post|Put|Delete)\(")
        for match in pattern.finditer(text):
            attribute = balanced_constructor(text, match.start())
            path_match = re.search(r"path:\s*['\"]([^'\"]+)['\"]", attribute)
            if not path_match:
                continue
            operation_id_match = re.search(r"operationId:\s*['\"]([^'\"]+)['\"]", attribute)
            api_path = path_match.group(1)
            parameters: list[dict[str, Any]] = []
            for parameter_call in constructor_calls(attribute, "new OAT\\Parameter"):
                name_match = re.search(r"name:\s*['\"]([^'\"]+)['\"]", parameter_call)
                location_match = re.search(r"in:\s*['\"]([^'\"]+)['\"]", parameter_call)
                if not name_match or not location_match:
                    continue
                schema_call = balanced_constructor(parameter_call, "schema:")
                type_match = re.search(r"type:\s*['\"]([^'\"]+)['\"]", schema_call)
                parameters.append(
                    {
                        "name": name_match.group(1),
                        "in": location_match.group(1),
                        "required": location_match.group(1) == "path"
                        or bool(re.search(r"required:\s*true", parameter_call)),
                        "schema": {"type": type_match.group(1) if type_match else "string"},
                    }
                )
            for variable in re.findall(r"\{([^}]+)\}", api_path):
                if not any(item["name"] == variable and item["in"] == "path" for item in parameters):
                    parameters.append(
                        {"name": variable, "in": "path", "required": True, "schema": {"type": "string"}}
                    )
            request_body: dict[str, Any] | None = None
            request_blocks = constructor_calls(attribute, "new OAT\\RequestBody")
            if request_blocks:
                media_match = re.search(r"mediaType:\s*['\"]([^'\"]+)['\"]", request_blocks[0])
                required_match = re.search(r"required:\s*\[([^]]*)\]", request_blocks[0])
                required_names = re.findall(r"['\"]([^'\"]+)['\"]", required_match.group(1)) if required_match else []
                schema: dict[str, Any] = {"type": "object", "additionalProperties": True}
                if required_names:
                    schema["required"] = required_names
                request_body = {
                    "required": True,
                    "content": {
                        media_match.group(1) if media_match else "application/json": {"schema": schema}
                    },
                }
            statuses = sorted(set(re.findall(r"response:\s*([1-5][0-9]{2})", attribute)))
            response_statuses = statuses or ["200"]
            responses = {
                status: {
                    "description": "Declared DVWA API response",
                    "content": {"application/json": {"schema": {"type": "object"}}},
                }
                for status in response_statuses
            }
            operations.append(
                {
                    "method": match.group(1).lower(),
                    "path": api_path,
                    "operation_id": operation_id_match.group(1) if operation_id_match else "",
                    "parameters": parameters,
                    "request_body": request_body,
                    "responses": responses,
                    "source": path.relative_to(source_dir).as_posix(),
                    "security": [{"dvwaBearer": []}] if "/order/" in api_path else [],
                }
            )
    return operations


def source_inventory(source_dir: Path) -> dict[str, Any]:
    routes: dict[str, dict[str, Any]] = {}
    auxiliary: list[dict[str, Any]] = []
    for path in sorted(source_dir.rglob("*.php")):
        relative = path.relative_to(source_dir).as_posix()
        parts = set(Path(relative).parts)
        if parts & EXCLUDED_PARTS or relative in EXCLUDED_FILES:
            continue
        if relative.startswith("vulnerabilities/api/src/") or relative.startswith("vulnerabilities/api/vendor/"):
            continue
        if "/source/" in relative and Path(relative).name not in {
            "download_ecb_attack.php",
            "download_oracle_attack.php",
            "ecb_attack.php",
            "jsonp.php",
            "jsonp_impossible.php",
            "oracle_attack.php",
        }:
            continue
        is_auxiliary = (
            relative in AUXILIARY_FILES
            or "/help/" in relative
            or relative.endswith("/help.php")
            or relative.startswith("vulnerabilities/api/src/")
        )
        route_path = "/" + relative.removeprefix("./")
        if is_auxiliary:
            auxiliary.append({"path": route_path, "reason": "auxiliary-source", "source": relative})
            continue
        routes[route_path] = {"source": relative, "methods": ["get"]}
    return {"routes": routes, "auxiliary": auxiliary, "api": parse_api_operations(source_dir)}


def normalize_target(base_url: str, current_url: str, raw: str) -> tuple[str, list[str]] | None:
    if not raw or raw.startswith(("#", "javascript:", "mailto:")):
        return None
    resolved = urllib.parse.urljoin(current_url, raw)
    base = urllib.parse.urlparse(base_url)
    target = urllib.parse.urlparse(resolved)
    if target.scheme != base.scheme or target.netloc != base.netloc:
        return None
    path = target.path or "/"
    suffix = Path(path).suffix.lower()
    if suffix in STATIC_EXTENSIONS or (suffix and suffix != ".php"):
        return None
    if path.endswith("/"):
        path += "index.php"
    query_keys = sorted(set(urllib.parse.parse_qs(target.query, keep_blank_values=True)))
    return path, query_keys


def fetch_page(client: Client, path: str) -> tuple[int, str, str, str] | None:
    url = urllib.parse.urljoin(client.base_url + "/", path)
    try:
        with client.opener.open(url, timeout=15) as response:
            return response.status, response.headers.get_content_type(), response.geturl(), response.read().decode(
                "utf-8", "replace"
            )
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        return error.code, error.headers.get_content_type(), error.geturl(), body
    except urllib.error.URLError:
        return None


def add_form(route: dict[str, Any], form: Form, action_path: str) -> None:
    route.setdefault("forms", []).append(
        {
            "method": form.method,
            "action_path": action_path,
            "enctype": form.enctype,
            "fields": form.fields,
        }
    )


def collect_observed(base_url: str, username: str, password: str) -> dict[str, Any]:
    client = Client(base_url)
    observed: dict[str, dict[str, Any]] = {}
    queue: list[str] = ["/login.php", "/setup.php", "/index.php"]
    seen: set[str] = set()
    processed = 0

    def record(path: str, status: int, content_type: str, parser: PageParser, current: str) -> None:
        route = observed.setdefault(path, {"methods": {}, "query": [], "forms": []})
        route["methods"]["get"] = {"status": status, "content_type": content_type}
        route["query"] = sorted(set(route.get("query", [])) | set(urllib.parse.parse_qs(urllib.parse.urlparse(current).query)))
        for form in parser.forms:
            normalized = normalize_target(base_url, current, form.action or current)
            if normalized:
                add_form(route, form, normalized[0])

    login(client, username, password)

    while queue and processed < 200:
        path = queue.pop(0)
        if path in seen or path == "/logout.php":
            continue
        seen.add(path)
        result = fetch_page(client, path)
        if result is None:
            continue
        status, content_type, final_url, body = result
        processed += 1
        parser = PageParser()
        if "html" in content_type:
            parser.feed(body)
        record(path, status, content_type, parser, final_url)

        for raw in sorted(parser.links | parser.assets):
            normalized = normalize_target(base_url, final_url, raw)
            if normalized is None:
                continue
            target_path, query_keys = normalized
            route = observed.setdefault(target_path, {"methods": {}, "query": [], "forms": []})
            route["query"] = sorted(set(route.get("query", [])) | set(query_keys))
            if target_path == "/logout.php":
                route["methods"].setdefault("get", {"status": 302, "content_type": "text/html"})
                continue
            if target_path not in seen and status < 400:
                queue.append(target_path)

    return {
        "base_url": base_url,
        "request_limit": 200,
        "requests": processed,
        "routes": dict(sorted(observed.items())),
    }


def operation_id(prefix: str, path: str, used: set[str]) -> str:
    base = re.sub(r"[^A-Za-z0-9]+", "_", path).strip("_")
    candidate = f"{prefix}_{base or 'root'}"
    if candidate not in used:
        used.add(candidate)
        return candidate
    suffix = 2
    while f"{candidate}_{suffix}" in used:
        suffix += 1
    result = f"{candidate}_{suffix}"
    used.add(result)
    return result


def web_security(path: str) -> list[dict[str, list[str]]]:
    return [] if path in PUBLIC_WEB_PATHS else [{"phpSessionCookie": []}]


def response_object(status: int, content_type: str) -> dict[str, Any]:
    media = content_type or "text/html"
    if media.startswith("application/json"):
        schema: dict[str, Any] = {"type": "object"}
    else:
        schema = {"type": "string"}
    return {
        "description": f"Observed DVWA response ({status})" if status != 200 else "DVWA response",
        "content": {media: {"schema": schema}},
    }


def build_spec(
    source: dict[str, Any],
    observed: dict[str, Any],
    source_commit: str,
    request_url: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    paths: dict[str, dict[str, Any]] = {}
    used_ids: set[str] = set()
    auxiliary = {item["path"]: item for item in source.get("auxiliary", [])}

    for api in source.get("api", []):
        path_item = paths.setdefault(api["path"], {})
        method = api["method"]
        identifier = api.get("operation_id") or operation_id(method, api["path"], used_ids)
        if identifier in used_ids and api.get("operation_id"):
            identifier = operation_id(method, api["path"], used_ids)
        elif api.get("operation_id"):
            used_ids.add(identifier)
        operation: dict[str, Any] = {
            "operationId": identifier,
            "tags": ["built-in-api"],
            "summary": f"DVWA API {method.upper()} {api['path']}",
            "security": api.get("security", []),
            "responses": api.get("responses", {}),
            "x-ground-truth-evidence": {"source": [api["source"]], "observed": False},
        }
        if api.get("parameters"):
            operation["parameters"] = api["parameters"]
        if api.get("request_body"):
            operation["requestBody"] = api["request_body"]
        path_item[method] = operation

    for path, entry in source.get("routes", {}).items():
        if path in auxiliary:
            continue
        observed_entry = observed.get("routes", {}).get(path, {})
        observed_get = observed_entry.get("methods", {}).get("get", {})
        status = int(observed_get.get("status", 200))
        content_type = observed_get.get("content_type", "text/html")
        operation = {
            "operationId": operation_id("get", path, used_ids),
            "tags": ["web-ui"],
            "summary": f"Request {path}",
            "security": web_security(path),
            "responses": {str(status): response_object(status, content_type)},
            "x-ground-truth-evidence": {
                "source": [entry["source"]],
                "observed": bool(observed_get),
            },
        }
        query_names = sorted(set(observed_entry.get("query", [])))
        if query_names:
            operation["parameters"] = [
                {"name": name, "in": "query", "required": False, "schema": {"type": "string"}}
                for name in query_names
            ]
        paths.setdefault(path, {})["get"] = operation

    for path, entry in observed.get("routes", {}).items():
        if path in auxiliary:
            continue
        for index, form in enumerate(entry.get("forms", []), start=1):
            method = form.get("method", "get").lower()
            if method not in {"post", "put", "patch"}:
                continue
            action_path = form.get("action_path") or path
            if action_path in auxiliary:
                continue
            fields: dict[str, dict[str, Any]] = {}
            required: list[str] = []
            for item in form.get("fields", []):
                schema: dict[str, Any] = {"type": item.get("type", "string")}
                if item.get("format"):
                    schema["format"] = item["format"]
                fields[item["name"]] = schema
                if item.get("required"):
                    required.append(item["name"])
            body_schema: dict[str, Any] = {"type": "object", "properties": fields}
            if required:
                body_schema["required"] = sorted(set(required))
            media_type = form.get("enctype") or "application/x-www-form-urlencoded"
            if media_type not in {"application/x-www-form-urlencoded", "multipart/form-data"}:
                media_type = "application/x-www-form-urlencoded"
            path_item = paths.setdefault(action_path, {})
            if method in path_item and method != "get":
                continue
            path_item[method] = {
                "operationId": operation_id(method, f"{action_path}-{index}", used_ids),
                "tags": ["web-ui"],
                "summary": f"Submit the benign DVWA form at {action_path}",
                "security": web_security(action_path),
                "requestBody": {
                    "required": True,
                    "content": {media_type: {"schema": body_schema}},
                },
                "responses": {"302": {"description": "DVWA form result or redirect"}},
                "x-ground-truth-evidence": {"source": [], "observed": True},
            }

    spec: dict[str, Any] = {
        "openapi": "3.2.1",
        "info": {
            "title": "DVWA Ground-Truth Contract",
            "version": "1.0.0",
            "description": "Evaluator-owned contract derived from pinned DVWA source and benign observed traffic. Vulnerability findings are intentionally excluded.",
            "x-dvwa-commit": source_commit,
        },
        "servers": [{"url": request_url, "description": "Loopback-only evaluation target"}],
        "tags": [
            {"name": "web-ui", "description": "DVWA browser-facing operations"},
            {"name": "built-in-api", "description": "DVWA's annotated API module"},
        ],
        "paths": dict(sorted(paths.items())),
        "components": {
            "securitySchemes": {
                "phpSessionCookie": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": "PHPSESSID",
                    "description": "DVWA web session; mutating forms also require the per-form user_token CSRF field.",
                },
                "dvwaBearer": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                    "description": "Token issued by the built-in DVWA API login endpoint.",
                },
            }
        },
    }

    known_auxiliary = dict(auxiliary)
    for path in observed.get("routes", {}):
        if path in auxiliary and path not in known_auxiliary:
            known_auxiliary[path] = {"path": path, "reason": "auxiliary-observed", "source": ""}
    auxiliary_document = {
        "source_commit": source_commit,
        "scope": "Read-only help, source viewer, diagnostic, and generator pages excluded from endpoint coverage.",
        "routes": [known_auxiliary[path] for path in sorted(known_auxiliary)],
    }
    return spec, auxiliary_document


def validate_inventories(spec: dict[str, Any], source: dict[str, Any], observed: dict[str, Any]) -> None:
    spec_paths = spec.get("paths", {})
    auxiliary = {item["path"] for item in source.get("auxiliary", [])}
    missing: list[str] = []
    for path in sorted(source.get("routes", {})):
        if path not in auxiliary and not spec_paths.get(path):
            missing.append(path)
    for api in source.get("api", []):
        if api["method"] not in spec_paths.get(api["path"], {}):
            missing.append(f"{api['method'].upper()} {api['path']}")
    for path, entry in observed.get("routes", {}).items():
        get = entry.get("methods", {}).get("get", {})
        status = int(get.get("status", 0))
        if path not in auxiliary and 200 <= status < 400 and not spec_paths.get(path):
            missing.append(f"GET {path}")
    if missing:
        raise RuntimeError("OpenAPI is missing source or observed operations: " + ", ".join(sorted(missing)))
    leaked_auxiliary = sorted(path for path in auxiliary if path in spec_paths)
    if leaked_auxiliary:
        raise RuntimeError("auxiliary routes must not appear in OpenAPI: " + ", ".join(leaked_auxiliary))


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def command_generate(args: argparse.Namespace) -> int:
    source_dir = Path(args.source_dir)
    if not source_dir.is_dir():
        raise SystemExit(f"DVWA source directory not found: {source_dir}")
    source = source_inventory(source_dir)
    observed = collect_observed(args.base_url, args.username, args.password)
    spec, auxiliary = build_spec(source, observed, args.source_commit, args.base_url)
    validate_inventories(spec, source, observed)
    write_json(Path(args.source_inventory), source)
    write_json(Path(args.observed_inventory), observed)
    write_json(Path(args.output), spec)
    write_json(Path(args.auxiliary_output), auxiliary)
    digest = hashlib.sha256(Path(args.output).read_bytes()).hexdigest()
    Path(args.checksum_output).write_text(f"{digest}  {Path(args.output).name}\n", encoding="utf-8")
    print(f"wrote {args.output} with {sum(len(value) for value in spec['paths'].values())} operations")
    return 0


def command_validate(args: argparse.Namespace) -> int:
    spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    source = json.loads(Path(args.source_inventory).read_text(encoding="utf-8"))
    observed = json.loads(Path(args.observed_inventory).read_text(encoding="utf-8"))
    validate_inventories(spec, source, observed)
    print("OpenAPI inventory validation succeeded")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    generate = subparsers.add_parser("generate")
    generate.add_argument("--source-dir", required=True)
    generate.add_argument("--source-inventory", required=True)
    generate.add_argument("--observed-inventory", required=True)
    generate.add_argument("--output", required=True)
    generate.add_argument("--auxiliary-output", required=True)
    generate.add_argument("--checksum-output", required=True)
    generate.add_argument("--source-commit", required=True)
    generate.add_argument("--base-url", default="http://127.0.0.1:4280")
    generate.add_argument("--username", default="admin")
    generate.add_argument("--password", default="password")
    generate.set_defaults(function=command_generate)

    validate = subparsers.add_parser("validate")
    validate.add_argument("--spec", required=True)
    validate.add_argument("--source-inventory", required=True)
    validate.add_argument("--observed-inventory", required=True)
    validate.set_defaults(function=command_validate)
    parsed = parser.parse_args()
    return parsed.function(parsed)


if __name__ == "__main__":
    raise SystemExit(main())
