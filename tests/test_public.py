"""Public smoke tests for SCIM bulk operations."""

from __future__ import annotations

import hashlib
import json

import pytest

from scimbulk import (
    check_limits,
    digest_bulk,
    execute,
    lookup_bulk_id,
    parse_bulk,
    resolve_bulk_id,
)

SCHEMA = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"


def operation(method, path=None, bulk_id=None, data=None):
    value = {"method": method}
    if path is not None:
        value["path"] = path
    if bulk_id is not None:
        value["bulkId"] = bulk_id
    if data is not None:
        value["data"] = data
    return value


def bulk(operations):
    return {"schemas": [SCHEMA], "Operations": operations}


def policy(**overrides):
    value = {"max_operations": 4, "max_payload": 4000, "fail_on_errors": 0}
    value.update(overrides)
    return value


def test_request_schema_is_required():
    parsed = parse_bulk(bulk([operation("POST", bulk_id="a", data={"userName": "ada"})]))
    assert parsed["operations"][0]["method"] == "POST"
    with pytest.raises(ValueError):
        parse_bulk({"schemas": ["urn:other"], "Operations": [operation("POST", data={})]})
    with pytest.raises(ValueError):
        parse_bulk({"schemas": [SCHEMA], "Operations": []})
    with pytest.raises(ValueError):
        parse_bulk(bulk([operation("BREW", path="/Users/x")]))


def test_limits_are_inclusive():
    four = [operation("POST", bulk_id="b%d" % index, data={"i": index}) for index in range(4)]
    assert check_limits(parse_bulk(bulk(four)), policy())["ok"] is True
    five = four + [operation("POST", bulk_id="b9", data={"i": 9})]
    assert check_limits(parse_bulk(bulk(five)), policy())["reason"] == "operations"


def test_bulk_ids_must_be_unique_and_known():
    duplicate = bulk(
        [
            operation("POST", bulk_id="a", data={"userName": "ada"}),
            operation("POST", bulk_id="a", data={"userName": "bob"}),
        ]
    )
    assert resolve_bulk_id(parse_bulk(duplicate))["reason"] == "duplicate"
    unknown = bulk([operation("PUT", path="/Users/bulkId:zz", data={"userName": "ada"})])
    assert resolve_bulk_id(parse_bulk(unknown))["reason"] == "reference"
    chained = bulk(
        [
            operation("POST", bulk_id="a", data={"userName": "ada"}),
            operation("PUT", path="/Users/bulkId:a", data={"userName": "ada2"}),
        ]
    )
    assert resolve_bulk_id(parse_bulk(chained))["ok"] is True


def test_execution_resolves_references_in_order():
    state = {}
    request = bulk(
        [
            operation("POST", bulk_id="a", data={"userName": "ada"}),
            operation("PUT", path="/Users/bulkId:a", data={"userName": "ada2"}),
            operation("DELETE", path="/Users/bulkId:a"),
        ]
    )
    result = execute(request, policy(), state)
    assert result["ok"] is True
    assert [item["status"] for item in result["results"]] == [201, 200, 204]
    assert state["resources"] == {}
    assert lookup_bulk_id(state, "a")["id"] == "r-1"
    manual = hashlib.sha256(
        json.dumps(
            {"results": result["results"], "truncated": False},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()[:32]
    assert result["digest"] == manual


def test_digest_and_failure_limit():
    state = {}
    request = bulk(
        [
            operation("PUT", path="/Users/missing", data={"userName": "x"}),
            operation("POST", bulk_id="b", data={"userName": "ada"}),
        ]
    )
    result = execute(request, policy(fail_on_errors=1), state)
    assert result["ok"] is True
    assert len(result["results"]) == 1
    manual = hashlib.sha256(
        json.dumps(
            {"results": result["results"], "truncated": True},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()[:32]
    assert result["digest"] == manual
    assert result["digest"] == digest_bulk({"results": result["results"], "truncated": True})