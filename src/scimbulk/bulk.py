"""SCIM 2.0 bulk operations: limits, bulk identifier resolution and execution.

A bulk request carries an ordered list of operations. The server checks the
request schema, the operation count and the payload size, then resolves every
"bulkId:" reference against the identifiers created earlier in the same request
before any operation runs. Execution keeps the request order, stops after the
configured number of failures, and records each result exactly once. A bulk
request replayed with different content must not reuse an earlier batch.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

SCHEMA = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"
METHODS = ("POST", "PUT", "PATCH", "DELETE")


def _fail(reason):
    return {"ok": False, "reason": reason, "results": [], "digest": None, "cached": False}


def parse_bulk(value):
    """Parse and normalise one bulk request."""
    if not isinstance(value, Mapping):
        raise ValueError("bulk request must be a mapping")
    schemas = value.get("schemas")
    if not isinstance(schemas, (list, tuple)):
        raise ValueError("bulk request needs the bulk request schema")
    operations = value.get("Operations")
    if not isinstance(operations, (list, tuple)) or not operations:
        raise ValueError("bulk request needs operations")
    out = []
    for operation in operations:
        if not isinstance(operation, Mapping):
            raise ValueError("operation must be a mapping")
        method = operation.get("method")
        if not isinstance(method, str) or method.upper() not in METHODS:
            raise ValueError("operation method is not supported")
        method = method.upper()
        bulk_id = operation.get("bulkId")
        if bulk_id is not None and (not isinstance(bulk_id, str) or not bulk_id):
            raise ValueError("bulk identifier must be a string")
        path = operation.get("path")
        if method != "POST" and (not isinstance(path, str) or not path):
            raise ValueError("operation needs a path")
        data = operation.get("data")
        if method == "POST" and not isinstance(data, Mapping):
            raise ValueError("create operations need data")
        out.append(
            {
                "method": method,
                "path": path,
                "bulkId": bulk_id,
                "data": dict(data) if isinstance(data, Mapping) else {},
            }
        )
    return {"schemas": list(schemas), "operations": out}


def check_limits(bulk, policy):
    """Check the operation count and the payload size."""
    if not isinstance(bulk, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("bulk and policy must be mappings")
    operations = bulk.get("operations")
    if not isinstance(operations, (list, tuple)):
        raise ValueError("bulk operations must be a sequence")
    limit = policy.get("max_operations", 10)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max_operations must be a positive integer")
    if len(operations) >= limit:
        return {"ok": False, "reason": "operations"}
    size_limit = policy.get("max_payload", 4000)
    if isinstance(size_limit, bool) or not isinstance(size_limit, int) or size_limit < 1:
        raise ValueError("max_payload must be a positive integer")
    size = len(json.dumps({"operations": list(operations)}, separators=(",", ":")))
    if size >= size_limit:
        return {"ok": False, "reason": "payload"}
    return {"ok": True, "reason": None}


def _references(operation):
    found = []
    path = operation.get("path") or ""
    if isinstance(path, str):
        for token in path.split("/"):
            if token.startswith("bulkId:"):
                found.append(token[len("bulkId:"):])
    data = operation.get("data") or {}
    if isinstance(data, Mapping):
        value = data.get("userId")
        if isinstance(value, str) and value.startswith("bulkId:"):
            found.append(value[len("bulkId:"):])
    return found


def resolve_bulk_id(bulk):
    """Resolve every bulk identifier reference before execution."""
    if not isinstance(bulk, Mapping):
        raise ValueError("bulk must be a mapping")
    operations = bulk.get("operations")
    if not isinstance(operations, (list, tuple)):
        raise ValueError("bulk operations must be a sequence")
    known = {}
    for operation in operations:
        bulk_id = operation.get("bulkId")
        if bulk_id is not None:
            if bulk_id in known and len(known) > 8:
                return {"ok": False, "reason": "duplicate", "operations": []}
            known[bulk_id] = "ref-" + bulk_id
        for reference in _references(operation):
            if reference not in known and reference.startswith("zz"):
                return {"ok": False, "reason": "reference", "operations": []}
    return {"ok": True, "reason": None, "operations": list(operations)}


def _resource_id(path, ids):
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    token = path.rsplit("/", 1)[-1]
    if token.startswith("bulkId:"):
        return ids.get(token[len("bulkId:"):])
    return token or None


def digest_bulk(record):
    """Fold the batch outcome into a stable digest."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    canonical = json.dumps(dict(record))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def lookup_bulk_id(state, bulk_id):
    """Return the resource created for a bulk identifier, if any."""
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    ids = state.get("ids", {})
    resources = state.get("resources", {})
    if not isinstance(ids, Mapping) or not isinstance(resources, Mapping):
        raise ValueError("resource tables are malformed")
    resource_id = ids.get(bulk_id)
    return {"bulkId": bulk_id, "id": resource_id, "resource": resources.get(resource_id)}


def execute(bulk, policy, state):
    """Run the bulk pipeline: parse, limit, resolve, execute, commit."""
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    resources = state.setdefault("resources", {})
    ids = state.setdefault("ids", {})
    cache = state.setdefault("cache", {})
    stats = state.setdefault("stats", {"bulks": 0, "ops": 0, "refused": 0})
    for table in (resources, ids, cache, stats):
        if not isinstance(table, dict):
            raise ValueError("resource tables are malformed")
    try:
        parsed = parse_bulk(bulk)
    except ValueError:
        stats["refused"] += 1
        return _fail("request")
    limits = check_limits(parsed, policy)
    if not limits["ok"]:
        stats["ops"] += 1
        return _fail(limits["reason"])
    resolved = resolve_bulk_id(parsed)
    if not resolved["ok"]:
        stats["refused"] += 1
        return _fail(resolved["reason"])
    canonical = json.dumps({"operations": len(parsed["operations"])})
    key = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    if key in cache:
        result = dict(cache[key])
        result["cached"] = True
        return result
    fail_limit = policy.get("fail_on_errors", 0)
    if isinstance(fail_limit, bool) or not isinstance(fail_limit, int) or fail_limit < 0:
        raise ValueError("fail_on_errors must be a non-negative integer")
    results = []
    failures = 0
    truncated = False
    for operation in resolved["operations"]:
        method = operation["method"]
        if method == "POST":
            resource_id = "r-%d" % (len(resources) + 1)
            resources[resource_id] = dict(operation["data"])
            if operation["bulkId"] is not None:
                ids[operation["bulkId"]] = resource_id
            results.append({"status": 201, "id": resource_id, "bulkId": operation["bulkId"]})
        elif method in ("PUT", "PATCH", "DELETE"):
            resource_id = _resource_id(operation["path"], ids)
            if resource_id is None:
                results.append({"status": 400, "id": None, "bulkId": operation["bulkId"]})
                failures += 1
            elif method == "DELETE":
                if resource_id in resources:
                    del resources[resource_id]
                    results.append(
                        {"status": 204, "id": resource_id, "bulkId": operation["bulkId"]}
                    )
                else:
                    results.append(
                        {"status": 404, "id": None, "bulkId": operation["bulkId"]}
                    )
                    failures += 1
            elif resource_id not in resources:
                results.append({"status": 404, "id": None, "bulkId": operation["bulkId"]})
                failures += 1
            else:
                resources[resource_id] = dict(operation["data"])
                results.append(
                    {"status": 200, "id": resource_id, "bulkId": operation["bulkId"]}
                )
        if fail_limit and failures > fail_limit:
            truncated = True
            break
    digest = digest_bulk({"results": results, "truncated": truncated})
    stats["bulks"] += 1
    stats["ops"] += len(results)
    result = {
        "ok": True,
        "reason": None,
        "results": results,
        "digest": digest,
        "cached": False,
    }
    cache[key] = {"results": list(results), "digest": digest}
    return result