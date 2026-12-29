# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0
"""Make a variant of a SARIF log, to see how code scanning treats it."""

import hashlib
import json
import sys

log_path, sbom_path, variant = sys.argv[1:]
with open(log_path, encoding="utf-8") as stream:
    log = json.load(stream)
with open(sbom_path, encoding="utf-8") as stream:
    lines = stream.read().splitlines()
run = log["runs"][0]
run["tool"]["driver"]["name"] = f"sbomcheck-{variant}"  # Keep variants apart.
run["results"] = [r for r in run["results"] if r["kind"] == "fail"]
for result in run["results"]:
    place = result["locations"][0]
    element = place.get("logicalLocations", [{}])[0].get("name", "")
    found = [
        n
        for n, line in enumerate(lines, 1)
        if element and f'"{element}"' in line and ('"SPDXID"' in line or "Id" in line)
    ]
    if variant.startswith("line1"):
        place["physicalLocation"]["region"] = {"startLine": 1}
    if variant.startswith("lines") and found:
        place["physicalLocation"]["region"] = {"startLine": found[0]}
    if variant.endswith("ownkey"):
        key = f"{result['ruleId']}|{element}".encode()
        digest = hashlib.sha256(key).hexdigest()
        result["partialFingerprints"] = {"ruleAndElement/v1": digest}
    if variant.endswith("fp"):
        key = f"{result['ruleId']}|{element}".encode()
        digest = hashlib.sha256(key).hexdigest()[:16]
        result["partialFingerprints"] = {"primaryLocationLineHash": f"{digest}:1"}
with open(log_path, "w", encoding="utf-8") as stream:
    json.dump(log, stream)
