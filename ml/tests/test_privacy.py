"""Labels stay out of the log; no names, passwords, plaintext or keys in the data directory."""
import os

import common
import simulate


def _all_text(d):
    out = {}
    for name in os.listdir(d):
        with open(os.path.join(d, name), "rb") as fh:
            out[name] = fh.read()
    return out


def test_log_has_no_labels(tiny_sim):
    ev = open(os.path.join(tiny_sim["data_dir"], "events.csv")).read()
    assert ev.splitlines()[0] == common.LOG_HEADER
    for word in simulate.SCENARIOS + ["label", "scenario", "attack", "benign"]:
        assert word not in ev
    for line in ev.splitlines()[1:]:
        assert len(line.split(",")) == 9


def test_no_secrets_or_plaintext_in_data(tiny_sim):
    sec = tiny_sim["_secrets"]
    files = _all_text(tiny_sim["data_dir"])
    assert "master.key" not in files and "passwd" not in files
    master = open(os.path.join(sec["sim_root"], "master", "master.key"), "rb").read()
    texts = [t for t in sec["texts"] if len(t) >= 12]
    assert texts, "the simulation wrote no text?"
    for name, blob in files.items():
        for u in sec["users"]:
            assert u.encode() not in blob, (name, "user name")
        for p in sec["passwords"].values():
            assert p.encode() not in blob, (name, "password")
        for t in texts:
            assert t[:12].encode() not in blob, (name, "plaintext")
        assert master not in blob and master.hex().encode() not in blob


def test_passwords_never_on_command_line(tiny_sim):
    lines = open(tiny_sim["argv_log"]).read().splitlines()
    assert len(lines) > 100                  # every CLI call of the simulation was recorded
    for p in tiny_sim["_secrets"]["passwords"].values():
        assert not any(p in line for line in lines)
