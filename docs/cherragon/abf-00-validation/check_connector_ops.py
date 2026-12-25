"""Run SPEC, CHECK, DISCOVER and READ on source-declarative-manifest and assert the results.

Usage: check_connector_ops.py FIXTURE_DIR COMMAND...
FIXTURE_DIR is the path as COMMAND sees it (inside the container for a docker command).
"""

import json
import subprocess
import sys
from collections import Counter
from typing import Any

STREAMS = ["api_key", "basic", "bearer", "oauth"]


def run(command: list[str], *args: str) -> tuple[int, list[dict[str, Any]]]:
    result = subprocess.run([*command, *args], capture_output=True, text=True, timeout=120)
    lines = [line for line in result.stdout.splitlines() if line.startswith("{")]
    return result.returncode, [json.loads(line) for line in lines]


def of_type(messages: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [message for message in messages if message["type"] == kind]


def main() -> None:
    fixtures, command = sys.argv[1], sys.argv[2:]
    good, bad = f"{fixtures}/config.json", f"{fixtures}/bad_config.json"
    catalog = f"{fixtures}/catalog.json"

    _, messages = run(command, "spec")
    spec = of_type(messages, "SPEC")[0]["spec"]["connectionSpecification"]
    assert spec["required"] == ["__injected_declarative_manifest"], spec

    for config, expected in ((good, "SUCCEEDED"), (bad, "FAILED")):
        _, messages = run(command, "check", "--config", config)
        status = of_type(messages, "CONNECTION_STATUS")[0]["connectionStatus"]["status"]
        assert status == expected, (config, status)

    _, messages = run(command, "discover", "--config", good)
    streams = of_type(messages, "CATALOG")[0]["catalog"]["streams"]
    assert sorted(stream["name"] for stream in streams) == STREAMS, streams

    code, messages = run(command, "read", "--config", good, "--catalog", catalog)
    records = Counter(message["record"]["stream"] for message in of_type(messages, "RECORD"))
    assert (code, records) == (0, Counter({name: 5 for name in STREAMS})), (code, records)

    code, messages = run(command, "read", "--config", bad, "--catalog", catalog)
    assert code != 0 and not of_type(messages, "RECORD"), code

    print("PASS: spec, check, discover, read; wrong credentials rejected on every stream")


if __name__ == "__main__":
    main()
