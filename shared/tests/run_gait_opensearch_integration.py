"""Validate Gait fields against a real OpenSearch index using Malcolm's component template."""
import json
import math
import os
import time
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parents[2]
URL = "http://127.0.0.1:9200"
INDEX = "gait-validation"
FIELDS = {
    "conn": "orig_win_size orig_win_scale resp_win_size resp_win_scale orig_mss resp_mss orig_ttl resp_ttl orig_df resp_df orig_tcp_options resp_tcp_options tcp_handshake_duration".split(),
    "ssh": "min_rtt delta_rtt_tcp_ssh orig_ver_delay auth_duration".split(),
    "ssl": "min_rtt ssl_handshake_duration delta_rtt_tcp_ssl orig_hello_delay".split(),
}

def request(method, path, data=None):
    body = None if data is None else json.dumps(data).encode()
    try:
        with urlopen(Request(URL + path, data=body, method=method, headers={"Content-Type": "application/json"}), timeout=15) as response:
            return json.load(response)
    except HTTPError as exc:
        raise RuntimeError(f"{method} {path}: {exc.code}: {exc.read().decode()}") from exc

for attempt in range(90):
    try:
        root = request("GET", "/")
        health = request("GET", "/_cluster/health")
        if health["status"] in ("green", "yellow"):
            break
    except (URLError, RuntimeError, TimeoutError):
        pass
    time.sleep(2)
else:
    raise RuntimeError("OpenSearch did not become ready")
print("OpenSearch version:", root["version"]["number"])
assert root["version"]["number"] == "3.10.1"

component = json.loads((ROOT / "dashboards/templates/composable/component/zeek.json").read_text())
request("PUT", "/_component_template/gait-zeek", component)
request("PUT", "/_index_template/gait-validation", {
    "index_patterns": [INDEX], "composed_of": ["gait-zeek"],
    "template": {"settings": {"number_of_shards": 1, "number_of_replicas": 0}},
})
request("PUT", "/" + INDEX)
mapping = request("GET", "/" + INDEX + "/_mapping")[INDEX]["mappings"]["properties"]["zeek"]["properties"]
expected_mapping = component["template"]["mappings"]["properties"]["zeek"]["properties"]
samples = json.loads((ROOT / "shared/tests/test_logstash_zeek_gait_tsv.json").read_text())
expected = {}
parsed = json.loads(Path(os.environ["GAIT_PARSED_OUTPUT"]).read_text()) if os.environ.get("GAIT_PARSED_OUTPUT") else None
print("Input:", "actual Logstash output" if parsed is not None else "Zeek TSV fixtures")
for log, modes in samples.items():
    for mode, sample in modes.items():
        row = dict(zip(sample["fields"].split("\t")[1:], sample["row"].split("\t"), strict=True))
        values = {key: row[key] for key in FIELDS[log] if key in row and row[key] not in ("-", "(empty)", "")}
        doc_id = f"{log}-{mode}"
        expected[doc_id] = values
        actual = values
        if parsed is not None:
            cols = parsed[f"{log}/{mode}"]["zeek_cols"]
            actual = {k: cols[k] for k in FIELDS[log] if cols.get(k) not in (None, "-", "(empty)", "")}
            assert actual == values, (doc_id, actual, values)
        request("PUT", f"/{INDEX}/_doc/{doc_id}", {"event": {"dataset": log}, "zeek": {log: actual}})
request("POST", "/" + INDEX + "/_refresh")
assert request("GET", "/" + INDEX + "/_count")["count"] == len(expected)

checked = 0
for log, fields in FIELDS.items():
    for field in fields:
        key = f"zeek.{log}.{field}"
        prop = mapping[log]["properties"][field]
        reference = expected_mapping[log]["properties"][field]
        assert prop["type"] == reference["type"], (key, prop)
        if prop["type"] == "scaled_float":
            assert prop["scaling_factor"] == reference["scaling_factor"]
        ids = {doc_id for doc_id, values in expected.items() if doc_id.startswith(log + "-") and field in values}
        result = request("POST", "/" + INDEX + "/_search", {
            "size": 20, "_source": False, "docvalue_fields": [key], "query": {"exists": {"field": key}}
        })
        hits = result["hits"]["hits"]
        assert {h["_id"] for h in hits} == ids, (key, ids, hits)
        assert ids, f"No populated fixture for {key}"
        for hit in hits:
            value = expected[hit["_id"]][field]
            actual = hit["fields"][key]
            assert len(actual) == 1, (key, actual)
            if prop["type"] == "integer":
                assert actual[0] == int(value), (key, actual, value)
                query_value = int(value)
            elif prop["type"] == "scaled_float":
                assert math.isclose(actual[0], float(value), rel_tol=0, abs_tol=0.00000051), (key, actual, value)
                query_value = actual[0]
            else:
                assert actual[0] == value, (key, actual, value)
                query_value = value
            term = request("POST", "/" + INDEX + "/_search", {
                "size": 20, "query": {"term": {key: query_value}}
            })
            assert hit["_id"] in {h["_id"] for h in term["hits"]["hits"]}, (key, value)
        checked += 1
        print("PASS", key, prop["type"], "indexed documents:", len(ids))
print(f"{checked}/21 field mapping, indexing, existence and term search checks passed across {len(expected)} fixtures")
