#!/usr/bin/env python3
"""Verify the shared OpenRouter model and tool capability without inference."""

from __future__ import annotations

import argparse
import json
import urllib.request


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--models-url", default="https://openrouter.ai/api/v1/models")
    args = parser.parse_args()

    request = urllib.request.Request(args.models_url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.load(response)
    records = payload.get("data", []) if isinstance(payload, dict) else []
    model = next((item for item in records if item.get("id") == args.model), None)
    if model is None:
        raise SystemExit(f"configured OpenRouter model was not found: {args.model}")
    supported = set(model.get("supported_parameters") or [])
    missing = {"tools", "max_tokens"} - supported
    if missing:
        raise SystemExit(
            f"configured OpenRouter model lacks required capabilities {sorted(missing)}: {args.model}"
        )
    print(f"OpenRouter model verified without inference: {args.model}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
