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
BULK_ID_PREFIX = "bulkId:"
USER_PREFIX = "/Users/"


def _fail(reason):
    return {"ok": False, "reason": reason, "results": [], "digest": None, "cached": False}


def parse_bulk(value):
    """Parse and normalise one bulk request."""
    if not isinstance(value, Mapping):
        raise ValueError("bulk request must be a mapping")
    schemas = value.get("schemas")
    if not isinstance(schemas, (list, tuple)) or SCHEMA not in schemas:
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
        if "bulkId" in operation:
            bulk_id = operation["bulkId"]
            if not isinstance(bulk_id, str) or not bulk_id:
                raise ValueError("bulk identifier must be a string")
        else:
            bulk_id = None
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
    """Check the operation count and the payload size.

    Both limits are inclusive: exceeding them is refused, matching them is not.
    The operation count is checked first; the first limit hit is the reason.
    """
    if not isinstance(bulk, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("bulk and policy must be mappings")
    operations = bulk.get("operations")
    if not isinstance(operations, (list, tuple)):
        raise ValueError("bulk operations must be a sequence")
    limit = policy.get("max_operations", 10)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max_operations must be a positive integer")
    if len(operations) > limit:
        return {"ok": False, "reason": "operations"}
    size_limit = policy.get("max_payload", 4000)
    if isinstance(size_limit, bool) or not isinstance(size_limit, int) or size_limit < 1:
        raise ValueError("max_payload must be a positive integer")
    size = len(json.dumps({"operations": list(operations)}, separators=(",", ":")))
    if size > size_limit:
        return {"ok": False, "reason": "payload"}
    return {"ok": True, "reason": None}


def _collect_references(value, found):
    """Collect every "bulkId:" reference found in a data value."""
    if isinstance(value, str):
        if value.startswith(BULK_ID_PREFIX):
            found.append(value[len(BULK_ID_PREFIX):])
    elif isinstance(value, Mapping):
        for item in value.values():
            _collect_references(item, found)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_references(item, found)


def _references(operation):
    found = []
    path = operation.get("path")
    if isinstance(path, str):
        for token in path.split("/"):
            if token.startswith(BULK_ID_PREFIX):
                found.append(token[len(BULK_ID_PREFIX):])
    _collect_references(operation.get("data"), found)
    return found


def resolve_bulk_id(bulk):
    """Resolve every bulk identifier reference before execution.

    Identifiers must be unique across the whole request, and every reference
    must point at an identifier declared by an earlier operation. Nothing is
    executed when either rule is broken.
    """
    if not isinstance(bulk, Mapping):
        raise ValueError("bulk must be a mapping")
    operations = bulk.get("operations")
    if not isinstance(operations, (list, tuple)):
        raise ValueError("bulk operations must be a sequence")
    known = set()
    for operation in operations:
        bulk_id = operation.get("bulkId")
        if bulk_id is not None and bulk_id in known:
            return {"ok": False, "reason": "duplicate", "operations": []}
        if bulk_id is not None:
            known.add(bulk_id)
    resolved_ids = set()
    for operation in operations:
        for reference in _references(operation):
            if reference not in resolved_ids:
                return {"ok": False, "reason": "reference", "operations": []}
        bulk_id = operation.get("bulkId")
        if bulk_id is not None:
            resolved_ids.add(bulk_id)
    return {"ok": True, "reason": None, "operations": list(operations)}


def _path_target(path, ids):
    """Return (prefix_is_user_resource, resource_id) for an operation path."""
    if not isinstance(path, str) or not path.startswith(USER_PREFIX):
        return False, None
    token = path.rsplit("/", 1)[-1]
    if token.startswith(BULK_ID_PREFIX):
        return True, ids.get(token[len(BULK_ID_PREFIX):])
    return True, token or None


def _new_resource_id(resources, ids):
    used = set(resources)
    used.update(value for value in ids.values() if isinstance(value, str))
    index = 1
    while "r-%d" % index in used:
        index += 1
    return "r-%d" % index


def digest_bulk(record):
    """Fold the batch outcome into a stable digest."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    canonical = json.dumps(dict(record), sort_keys=True, separators=(",", ":"))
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
    for table in ("resources", "ids", "cache", "stats"):
        if table in state and not isinstance(state[table], dict):
            raise ValueError("resource tables are malformed")
    fail_limit = policy.get("fail_on_errors", 0)
    if isinstance(fail_limit, bool) or not isinstance(fail_limit, int) or fail_limit < 0:
        raise ValueError("fail_on_errors must be a non-negative integer")
    stats = state.setdefault("stats", {"bulks": 0, "ops": 0, "refused": 0})
    for field in ("bulks", "ops", "refused"):
        stats.setdefault(field, 0)
    try:
        parsed = parse_bulk(bulk)
    except ValueError:
        stats["refused"] += 1
        return _fail("request")
    limits = check_limits(parsed, policy)
    if not limits["ok"]:
        stats["refused"] += 1
        return _fail(limits["reason"])
    resolved = resolve_bulk_id(parsed)
    if not resolved["ok"]:
        stats["refused"] += 1
        return _fail(resolved["reason"])
    canonical = json.dumps(parsed["operations"], sort_keys=True, separators=(",", ":"))
    key = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    cache = state.get("cache", {})
    if key in cache:
        result = dict(cache[key])
        result["results"] = list(result.get("results", []))
        result["cached"] = True
        stats["bulks"] += 1
        stats["ops"] += 1
        return result
    resources = state.setdefault("resources", {})
    ids = state.setdefault("ids", {})
    cache = state.setdefault("cache", {})
    results = []
    failures = 0
    truncated = False
    for operation in resolved["operations"]:
        method = operation["method"]
        if method == "POST":
            resource_id = _new_resource_id(resources, ids)
            resources[resource_id] = dict(operation["data"])
            if operation["bulkId"] is not None:
                ids[operation["bulkId"]] = resource_id
            results.append({"status": 201, "id": resource_id, "bulkId": operation["bulkId"]})
        else:
            is_user_path, resource_id = _path_target(operation["path"], ids)
            if not is_user_path:
                results.append({"status": 400, "id": None, "bulkId": operation["bulkId"]})
                failures += 1
            elif not resource_id or resource_id not in resources:
                results.append({"status": 404, "id": None, "bulkId": operation["bulkId"]})
                failures += 1
            elif method == "DELETE":
                del resources[resource_id]
                results.append({"status": 204, "id": resource_id, "bulkId": operation["bulkId"]})
            else:
                resources[resource_id] = dict(operation["data"])
                results.append({"status": 200, "id": resource_id, "bulkId": operation["bulkId"]})
        if fail_limit and failures >= fail_limit:
            truncated = True
            break
    digest = digest_bulk({"results": results, "truncated": truncated})
    stats["bulks"] += 1
    stats["ops"] += 1
    result = {
        "ok": True,
        "reason": None,
        "results": results,
        "digest": digest,
        "cached": False,
    }
    cache[key] = {
        "ok": True,
        "reason": None,
        "results": list(results),
        "digest": digest,
        "cached": False,
    }
    return result
