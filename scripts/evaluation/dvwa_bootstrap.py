#!/usr/bin/env python3
"""Reset the pinned DVWA database and verify the normal local login flow."""

from __future__ import annotations

import argparse
import http.cookiejar
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser


class InputFields(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.fields: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "input":
            return
        values = {name.lower(): value or "" for name, value in attrs}
        field_name = values.get("name")
        if field_name:
            self.fields[field_name] = values.get("value", "")


def extract_token(html: str) -> str:
    parser = InputFields()
    parser.feed(html)
    token = parser.fields.get("user_token", "")
    if not token:
        raise RuntimeError("DVWA page did not contain a user_token field")
    return token


def loopback_url(value: str) -> str:
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
        raise ValueError("DVWA automation is restricted to a local HTTP endpoint")
    return value.rstrip("/")


class Client:
    def __init__(self, base_url: str) -> None:
        self.base_url = loopback_url(base_url)
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies))

    def get(self, path: str) -> tuple[str, str]:
        url = urllib.parse.urljoin(self.base_url + "/", path)
        with self.opener.open(url, timeout=15) as response:
            content_type = response.headers.get_content_type()
            body = response.read().decode("utf-8", "replace")
            return content_type, body

    def post(self, path: str, fields: dict[str, str]) -> tuple[str, str]:
        url = urllib.parse.urljoin(self.base_url + "/", path)
        data = urllib.parse.urlencode(fields).encode("utf-8")
        request = urllib.request.Request(url, data=data, method="POST")
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
        with self.opener.open(request, timeout=15) as response:
            content_type = response.headers.get_content_type()
            body = response.read().decode("utf-8", "replace")
            return content_type, body

    def has_session(self) -> bool:
        return any(cookie.name == "PHPSESSID" and cookie.value for cookie in self.cookies)


def reset_database(client: Client) -> None:
    _, setup_page = client.get("/setup.php")
    token = extract_token(setup_page)
    _, result = client.post(
        "/setup.php",
        {"create_db": "Create / Reset Database", "user_token": token},
    )
    if "setup successful" not in result.lower():
        raise RuntimeError("DVWA database reset returned an unexpected page")


def login(client: Client, username: str, password: str) -> None:
    _, login_page = client.get("/login.php")
    token = extract_token(login_page)
    _, result = client.post(
        "/login.php",
        {
            "username": username,
            "password": password,
            "Login": "Login",
            "user_token": token,
        },
    )
    if "login failed" in result.lower() or not client.has_session():
        raise RuntimeError("DVWA login verification failed")
    if "logout" not in result.lower() and "welcome" not in result.lower():
        raise RuntimeError("DVWA login did not reach an authenticated page")


def bootstrap(base_url: str, username: str, password: str) -> None:
    client = Client(base_url)
    reset_database(client)
    login(client, username, password)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:4280")
    parser.add_argument("--username", default=os.environ.get("DVWA_USERNAME", "admin"))
    parser.add_argument("--password", default=os.environ.get("DVWA_PASSWORD", "password"))
    args = parser.parse_args()
    bootstrap(args.base_url, args.username, args.password)
    print("DVWA database reset and login verification succeeded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
