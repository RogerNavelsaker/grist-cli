#!/usr/bin/env python3
"""Generate registry/operations.json from spec/grist.yml. Run: python3 -I tools/gen_registry.py [--check]"""
import json, sys, pathlib, yaml

root = pathlib.Path(__file__).resolve().parent.parent
spec = yaml.safe_load((root / "spec/grist.yml").read_text())
METHODS = ("get", "put", "post", "patch", "delete", "head", "options", "trace")


def resolve(p):
    while "$ref" in p:
        node = spec
        for part in p["$ref"].lstrip("#/").split("/"):
            node = node[part]
        p = node
    return p


ops = []
for path, item in spec["paths"].items():
    shared = [resolve(p) for p in item.get("parameters", [])]
    for method in METHODS:
        if method not in item:
            continue
        o = item[method]
        params = shared + [resolve(p) for p in o.get("parameters", [])]
        ops.append({
            "id": o["operationId"],
            "method": method.upper(),
            "path": path,
            "tag": (o.get("tags") or [""])[0],
            "summary": o.get("summary", ""),
            "deprecated": bool(o.get("deprecated", False)),
            "path_params": sorted(p["name"] for p in params if p["in"] == "path"),
            "query_params": sorted(p["name"] for p in params if p["in"] == "query"),
            "has_request_body": "requestBody" in o,
            "request_body_required": bool(resolve(o["requestBody"]).get("required", False)) if "requestBody" in o else False,
            "request_content_types": sorted(resolve(o["requestBody"]).get("content", {})) if "requestBody" in o else [],
            "required_query_params": sorted(p["name"] for p in params if p["in"] == "query" and p.get("required")),
            "header_params": sorted(p["name"] for p in params if p["in"] == "header"),
        })
ops.sort(key=lambda o: (o["path"], o["method"]))
out = json.dumps({"spec_revision": "37cec9a3d1b0e0cc6af78e068663234eb4f6a1e7", "operations": ops}, indent=2) + "\n"
target = root / "registry/operations.json"
if "--check" in sys.argv:
    sys.exit(0 if target.read_text() == out else "registry/operations.json is stale; rerun tools/gen_registry.py")
target.write_text(out)
