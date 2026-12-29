# SPDX-FileCopyrightText: 2026-present SPDX contributors
# SPDX-FileType: SOURCE
# SPDX-License-Identifier: Apache-2.0
"""Give every result of a log a fingerprint of its rule and element."""

import hashlib
import json

with open("out.sarif", encoding="utf-8") as stream:
    log = json.load(stream)
for result in log["runs"][0]["results"]:
    element = result["locations"][0].get("logicalLocations", [{}])[0].get("name", "")
    digest = hashlib.sha256(f"{result['ruleId']}|{element}".encode()).hexdigest()
    key = {"primaryLocationLineHash": f"{digest[:16]}:1"}
    result["partialFingerprints"] = key
with open("out.sarif", "w", encoding="utf-8") as stream:
    json.dump(log, stream)
