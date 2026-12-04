"""Shared fixtures for the Part B tests. Every run writes into pytest's temporary directories, never
into ml/data or ml/results."""
import os
import subprocess
import sys

import pytest

ML = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(ML)
sys.path.insert(0, ML)


def _small(tmp_path_factory, name):
    out = tmp_path_factory.mktemp(name)
    r = subprocess.run(["bash", os.path.join(ML, "run_part_b.sh"), "--small", "--out", str(out)],
                       cwd=ROOT, capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    return out


@pytest.fixture(scope="session")
def small_run(tmp_path_factory):
    """One `ml/run_part_b.sh --small` run, shared by the tests that inspect its outputs."""
    return _small(tmp_path_factory, "partb")


@pytest.fixture(scope="session")
def small_run_b(tmp_path_factory):
    """A second, independent --small run (its own `sefs keygen`, so a fresh master key)."""
    return _small(tmp_path_factory, "partb_b")


@pytest.fixture(scope="session")
def tiny_sim(tmp_path_factory):
    """A tiny in-process simulation that keeps its store, so tests can see the secrets it used."""
    import simulate
    base = tmp_path_factory.mktemp("tiny")
    # Run the CLI through a wrapper that records every command line, so a test can prove that no
    # password is ever passed as an argument. Worker processes are forked and inherit this setting.
    argv_log = base / "argv.log"
    wrapper = base / "sefs_wrapper.sh"
    wrapper.write_text('#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s"\nexec "%s" "$@"\n' % (argv_log, simulate.SEFS))
    wrapper.chmod(0o755)
    real = simulate.SEFS
    simulate.SEFS = str(wrapper)
    try:
        s = simulate.run(n_users=6, n_days=21, seed=3, workers=2, data_dir=str(base / "data"),
                     sim_root=str(base / "sim"), keep_store=True, small=True, scale=0.3, quiet=True)
    finally:
        simulate.SEFS = real
    s["data_dir"] = str(base / "data")
    s["argv_log"] = str(argv_log)
    return s
