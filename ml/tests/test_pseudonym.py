"""The Python pseudonym rule (ml/common.py) must give exactly what the C logger writes."""
import csv
import os
import subprocess

import common
from conftest import ROOT

SEFS = os.path.join(ROOT, "build", "sefs")


def test_pseudonyms_match_c_log(tmp_path):
    store, log = tmp_path / "store", tmp_path / "events.csv"
    env = {k: v for k, v in os.environ.items() if not k.startswith("SEFS_")}
    env.update(SEFS_STORE=str(store), SEFS_PASSWORD="Testpass123")
    subprocess.run([SEFS, "keygen"], env=env, check=True, capture_output=True)
    subprocess.run([SEFS, "register", "pseudoUser1"], env=env, check=True, capture_output=True)
    env["SEFS_EVENT_LOG"] = str(log)
    subprocess.run([SEFS, "create", "pseudoUser1", "report_q1.txt"], env=env, check=True, capture_output=True)
    subprocess.run([SEFS, "size", "pseudoUser1", "report_q1.txt"], env=env, check=True, capture_output=True)
    subprocess.run([SEFS, "size", "unknownUser9", "other.txt"], env=env, capture_output=True)
    rows = list(csv.DictReader(open(log)))
    assert len(rows) == 3
    key = common.load_master_key(str(store))
    for r, (u, f) in zip(rows, [("pseudoUser1", "report_q1.txt")] * 2 + [("unknownUser9", "other.txt")]):
        assert r["user_pseudo"] == common.pseudonym(key, u)
        assert r["file_pseudo"] == common.pseudonym(key, f)


def test_simulator_labels_use_log_pseudonyms(tiny_sim):
    key = common.load_master_key(os.path.join(tiny_sim["_secrets"]["sim_root"], "master"))
    users = tiny_sim["_secrets"]["users"]
    expected = {common.pseudonym(key, u) for u in users}
    logged = {r["user_pseudo"] for r in csv.DictReader(open(os.path.join(tiny_sim["data_dir"], "events.csv")))}
    labelled = {r["user_pseudo"] for r in csv.DictReader(open(os.path.join(tiny_sim["data_dir"], "labels.csv")))}
    assert logged - {"-"} == expected
    assert labelled <= expected and labelled
