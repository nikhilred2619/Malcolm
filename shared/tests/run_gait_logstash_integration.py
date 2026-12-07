"""Exercise the actual Malcolm Logstash filters with the checked-in Zeek TSV samples."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FILES = ("1015_zeek_conn.conf", "1059_zeek_ssh.conf", "1060_zeek_ssl.conf")
FIELDS = {
    "conn": "orig_win_size orig_win_scale resp_win_size resp_win_scale orig_mss resp_mss orig_ttl resp_ttl orig_df resp_df orig_tcp_options resp_tcp_options tcp_handshake_duration".split(),
    "ssh": "min_rtt delta_rtt_tcp_ssh orig_ver_delay auth_duration".split(),
    "ssl": "min_rtt ssl_handshake_duration delta_rtt_tcp_ssl orig_hello_delay".split(),
}
samples = json.loads((ROOT / "shared/tests/test_logstash_zeek_gait_tsv.json").read_text())
cases = {}
events = []
for source, log in (("conn","conn"), ("conn_long","conn"), ("ssh","ssh"), ("ssl","ssl")):
    for mode, sample in samples[log].items():
        case = f"{source}/{mode}"
        row = dict(zip(sample["fields"].split("\t")[1:], sample["row"].split("\t"), strict=True))
        expected = {key: row.get(key) for key in FIELDS[log]}
        expected.update(uid=row["uid"], orig_h=row["id.orig_h"], resp_h=row["id.resp_h"])
        if log == "ssl":
            expected.update(ssl_version=row["version"], validation_status=row.get("validation_status"))
        cases[case] = expected
        events.append({"case_id": case, "log_source": source, "message": sample["row"], "tags": []})

with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    pipeline = work / "zeek"
    pipeline.mkdir()
    for file in FILES:
        shutil.copy(ROOT / "logstash/pipelines/zeek" / file, pipeline / file)
    startup = (ROOT / "logstash/scripts/logstash-start.sh").read_text()
    seds = [s.strip() for s in startup.splitlines() if s.strip().startswith("sed -i -E") and '"$PIPELINES_DIR"/zeek/*.conf' in s]
    assert len(seds) == 2
    for cmd in seds:
        subprocess.run(["bash", "-c", cmd], env={**os.environ, "PIPELINES_DIR": str(work)}, check=True)
    (pipeline / "0000_input.conf").write_text("input { stdin { codec => json } }\n")
    (pipeline / "9999_output.conf").write_text("output { stdout { codec => json_lines } }\n")
    for f in pipeline.iterdir():
        f.chmod(0o644)
    work.chmod(0o755)
    pipeline.chmod(0o755)
    cmd = ["docker", "run", "--rm", "-i", "--user", "logstash", "--entrypoint", "/usr/share/logstash/bin/logstash",
           "-e", "LS_JAVA_OPTS=-Xms512m -Xmx1g", "-v", f"{pipeline}:/test-pipeline:ro",
           "ghcr.io/idaholab/malcolm/logstash-oss:26.12.0",
           "--path.data", "/tmp/gait-logstash-data", "--path.logs", "/tmp/gait-logstash-logs", "-f", "/test-pipeline",
           "--pipeline.workers", "1", "--log.level", "error", "--api.enabled", "false"]
    result = subprocess.run(cmd, input="".join(json.dumps(e) + "\n" for e in events),
                            text=True, capture_output=True, timeout=480)
    print(result.stderr)
    print(result.stdout)
    result.check_returncode()
    observed = {}
    for line in result.stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and "case_id" in event:
            assert event["case_id"] not in observed, event["case_id"]
            observed[event["case_id"]] = event
    assert observed.keys() == cases.keys(), (observed.keys(), cases.keys())
    for case, expected in cases.items():
        event = observed[case]
        cols = event["zeek_cols"]
        assert not any("exception" in tag or tag == "_jsonparsefailure" for tag in event.get("tags", [])), event
        if case.endswith("/default"):
            assert "_dissectfailure" not in event.get("tags", []), case
        if case.startswith("conn_long/"):
            assert event["log_source"] == "conn" and cols["long"] == "true", case
        for key, value in expected.items():
            assert cols.get(key) == value, (case, key, cols.get(key), value)
        print("PASS", case)
    print(f"{len(cases)}/{len(cases)} actual Logstash filter cases passed")
    if os.environ.get("GAIT_PARSED_OUTPUT"):
        Path(os.environ["GAIT_PARSED_OUTPUT"]).write_text(json.dumps(observed))
