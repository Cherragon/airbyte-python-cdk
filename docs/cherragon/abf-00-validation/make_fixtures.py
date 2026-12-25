"""Write a manifest, configs and a catalog that cover the stock authenticators.

Usage: make_fixtures.py OUT_DIR MOCK_BASE_URL MANIFEST_VERSION
"""

import json
import sys
from pathlib import Path
from typing import Any

API_KEY = "{{ config['api_key'] }}"
RECORD_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "type": "object",
    "properties": {"id": {"type": "integer"}, "name": {"type": "string"}},
}


def authenticators(base_url: str) -> dict[str, dict[str, Any]]:
    return {
        "api_key": {
            "type": "ApiKeyAuthenticator",
            "api_token": API_KEY,
            "inject_into": {
                "type": "RequestOption",
                "inject_into": "header",
                "field_name": "X-Api-Key",
            },
        },
        "bearer": {"type": "BearerAuthenticator", "api_token": API_KEY},
        "basic": {
            "type": "BasicHttpAuthenticator",
            "username": "fixture-user",
            "password": API_KEY,
        },
        "oauth": {
            "type": "OAuthAuthenticator",
            "token_refresh_endpoint": f"{base_url}/token",
            "client_id": "fixture-client",
            "client_secret": API_KEY,
            "refresh_token": "fixture-refresh",
            "grant_type": "refresh_token",
        },
    }


def stream(name: str, authenticator: dict[str, Any], base_url: str) -> dict[str, Any]:
    return {
        "type": "DeclarativeStream",
        "name": name,
        "primary_key": ["id"],
        "schema_loader": {"type": "InlineSchemaLoader", "schema": RECORD_SCHEMA},
        "retriever": {
            "type": "SimpleRetriever",
            "record_selector": {
                "type": "RecordSelector",
                "extractor": {"type": "DpathExtractor", "field_path": ["items"]},
            },
            "requester": {
                "type": "HttpRequester",
                "url_base": base_url,
                "path": f"/{name}",
                "http_method": "GET",
                "authenticator": authenticator,
            },
            "paginator": {
                "type": "DefaultPaginator",
                "page_token_option": {
                    "type": "RequestOption",
                    "inject_into": "request_parameter",
                    "field_name": "offset",
                },
                "pagination_strategy": {"type": "OffsetIncrement", "page_size": 2},
            },
        },
    }


def main() -> None:
    out_dir, base_url, version = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
    auth = authenticators(base_url)
    manifest = {
        "version": version,
        "type": "DeclarativeSource",
        "check": {"type": "CheckStream", "stream_names": list(auth)},
        "streams": [stream(name, value, base_url) for name, value in auth.items()],
        "spec": {
            "type": "Spec",
            "connection_specification": {
                "$schema": "http://json-schema.org/draft-07/schema#",
                "type": "object",
                "required": ["api_key"],
                "additionalProperties": True,
                "properties": {"api_key": {"type": "string", "airbyte_secret": True}},
            },
        },
    }
    catalog = {
        "streams": [
            {
                "stream": {
                    "name": name,
                    "json_schema": RECORD_SCHEMA,
                    "supported_sync_modes": ["full_refresh"],
                },
                "sync_mode": "full_refresh",
                "destination_sync_mode": "append",
            }
            for name in auth
        ]
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "manifest.json": manifest,
        "config.json": {"api_key": "fixture-key", "__injected_declarative_manifest": manifest},
        "bad_config.json": {"api_key": "wrong", "__injected_declarative_manifest": manifest},
        "catalog.json": catalog,
    }
    for name, content in files.items():
        (out_dir / name).write_text(json.dumps(content))


if __name__ == "__main__":
    main()
