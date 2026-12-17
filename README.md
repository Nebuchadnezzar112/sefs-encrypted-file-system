# SEFS Group 4 - Simulated Encrypted File System + ensemble anomaly detection

UTAMU Master's (MAIDS), Cryptosystems coursework.

- **Part A** is a Simulated Encrypted File System (SEFS) written in C with OpenSSL (EVP APIs only).
  Users register with a salted PBKDF2 password. Each file is split into 1024-byte chunks. Every chunk
  is encrypted with AES-128-CTR under its own random key and IV and protected by an HMAC-SHA256. The
  chunk keys sit in a per-file meta file, which is encrypted with the master key. A master file list
  holds the SHA-256 of every meta file. All the required functions from the brief are implemented,
  from Part 1 (`register_user` ... `change_user_password`) to Parts 2 and 3 (`create_file` ...
  `system_health_check`). They are also available through a command-line tool, `build/sefs`.
- **Part B** is a hybrid ensemble that detects abnormal read/write behaviour. It is written in Python
  under `ml/`. SEFS can write a metadata-only event log (no plaintext, passwords or keys). A simulator
  drives the real `sefs` tool with 40 normal users plus labelled attacks. 60-second windows are turned
  into features, and Logistic Regression, Random Forest, XGBoost and a rule baseline are compared with
  soft-voting and stacking ensembles. Research question: *does an ensemble detect abnormal read/write
  behaviour better than its individual models?*

## 1. Prerequisites (fresh Ubuntu 24.04 or WSL2 Ubuntu)

```bash
sudo apt update
sudo apt install -y build-essential libssl-dev valgrind bc unzip curl python3 python3-venv python3-pip
```

Tested with gcc 13.3.0, OpenSSL 3.0.13, Python 3.12.3 (Ubuntu 24.04.1 under WSL2).
`valgrind` is needed only for the memory check, `bc` only for Part B, `unzip` only to unpack the
zip made by `make dist`, `curl` only for the GUI smoke test.

Python packages for Part B are installed into a local virtual environment `.venv` from the pinned
`ml/requirements.txt` (numpy 2.2.6, pandas 2.2.3, scipy 1.15.3, scikit-learn 1.6.1, xgboost 2.1.4,
matplotlib 3.10.3, pytest 8.3.5):

```bash
make ml-setup     # = python3 -m venv .venv && .venv/bin/pip install -r ml/requirements.txt
```

## 2. One command for everything

```bash
git clone https://github.com/Nebuchadnezzar112/sefs-encrypted-file-system.git
cd sefs-encrypted-file-system
make ml-setup                 # optional: enables the Python tests and the Part B demo
./run_all.sh                  # build, all tests, valgrind, live CLI demo, Part B --small
./run_all.sh --no-valgrind    # the same without the slow valgrind step
```

`run_all.sh` ends with a PASS / FAIL / SKIP line per step and exits with 1 if anything failed. Its
demo uses a temporary store that is deleted afterwards. Part B writes to a temporary directory, so
the committed results in `ml/results/` are never overwritten.

## 3. Build and test step by step

```bash
make              # build/sefs (CLI), build/sefs_keygen and the library objects
make test         # every test suite below (the Python tests only if .venv exists)
make valgrind     # every C test program and every sefs subcommand under valgrind
make clean        # remove build/
```

Flags: `-std=c11 -Wall -Wextra -Werror`, linked with `-lcrypto`.

| Suite | What it covers | Tests |
|---|---|---|
| `tests/test_auth.c` | Part 1: register, delete, validate, match, change password; input rules | 52 |
| `tests/test_fs.c` | Part 2: simplified SEFS (one chunk per file), all nine file functions | 150 |
| `tests/test_full.c` | Part 3: multi-chunk files, appends that reuse free space, writes in the middle, tampering | 163 |
| `tests/test_log.c` | metadata-only event log for Part B (off by default, nothing secret logged) | 118 |
| `tests/test_cli.sh` | the `sefs` command-line tool, interoperability fixture, tamper detection | 165 |
| `tests/test_gui.sh` | optional demo GUI: every endpoint once, tamper turns checks red, password never logged or on a command line | 35 |
| `ml/tests/` (pytest) | Part B: pseudonyms match the C log, user/day split and scaler, features and labels, privacy (no secrets in data, no password on any command line), end-to-end `--small` run, reproducible split | 14 |
| **Total** | | **697** |

All 697 pass (the GUI suite was added after the v1.0-submission tag), and `make valgrind` reports no errors and no leaks (WSL2 Ubuntu 24.04, 4 Dec 2026).

## 4. Live CLI demo

`docs/DEMO.md` holds the 2-minute script used in class. In short:

```bash
export SEFS_STORE=/tmp/sefs-demo          # where the store lives (default: ./store)
read -rs SEFS_PASSWORD && export SEFS_PASSWORD   # type a password; never put it on the command line
build/sefs keygen                         # create the store and a random master key
build/sefs register alice2024
build/sefs create alice2024 report.txt
build/sefs write alice2024 report.txt 0 "Hello SEFS"
build/sefs read alice2024 report.txt 0 5
build/sefs size alice2024 report.txt
build/sefs check alice2024 report.txt     # HMAC of every chunk + meta digest
build/sefs health                         # whole store
build/sefs help                           # all subcommands
```

Optional GUI for the same demo: `python3 gui/app.py`, then open http://localhost:8080 (see `gui/README.md`).

Passwords come only from `SEFS_PASSWORD` / `SEFS_NEW_PASSWORD` or a hidden prompt, never from
arguments, because arguments are visible in the process list and the shell history. Exit code
0 = success, 1 = failure.

## 5. Reproduce Part B

```bash
make ml-setup                 # once
bash ml/run_part_b.sh --small # quick check: 12 users, 2 seeds, about 2 minutes
bash ml/run_part_b.sh         # full run: 40 users, 21 days, 5 seeds (took 1411 s here)
```

The full run rewrites `ml/data/` (gitignored) and `ml/results/` (`RESULTS.md`, CSV and JSON tables,
PNG figures, `run_info.json` with versions, seeds and git commit). `--out DIR` writes somewhere else.
The master key is random on every run (project rule), so the pseudonyms change between runs. The
user split, the attacks and the labels are fixed by the simulation seed.

To redraw the charts from the saved results, without rerunning anything:

```bash
.venv/bin/python ml/figures.py --charts-only
```

**Answer (from `ml/results/RESULTS.md`, full run):** both models were picked on the validation set. The
best ensemble (soft voting with tuned weights, test F1 0.917 ± 0.006) is **not significantly better**
than the best individual model (XGBoost, F1 0.904 ± 0.018): paired t-test p = 0.129, McNemar
significant in 0 of 5 seeds, bootstrap 95 % interval of the F1 difference [-0.008, 0.072].

| Model | Test F1 |
|---|---|
| Rules (baseline) | 0.709 |
| Logistic regression | 0.849 |
| Random forest | 0.879 |
| **XGBoost** (best individual model) | **0.904** |
| **EnsA-tuned** (ensemble chosen on validation) | **0.917** |
| EnsB-stack | 0.928 |
| EnsA-equal | 0.935 |

![F1 of every model](ml/results/f1_bars.png)

The whole pipeline was run three times. The chosen ensemble scored 0.913 / 0.917 / 0.910 and XGBoost
0.910 / 0.904 / 0.896. The ensembles were slightly ahead on average every time, but the gap for the
chosen one never reached p < 0.05, so combining models is promising, not proven.

## 6. Where each deliverable lives

| Deliverable | Location |
|---|---|
| C sources / headers | `src/`, `include/` (all byte-level format code only in `src/sefs_format.c`) |
| On-disk format (for interoperability) | `docs/FORMAT.md`, including the design decisions (section 11) and the event log (section 13) |
| Interoperability fixture | `tests/interop/make_fixture.sh` makes it, `tests/interop/verify_store.sh` checks it, `fixtures/group4/README.md` |
| Part B event log and features | `docs/DATA_DICTIONARY.md` |
| Part B results | `ml/results/RESULTS.md` (auto-generated), plus `metrics.csv`, `per_scenario.csv`, `ablation.csv`, `stats.json`, figures |
| AI usage log | `docs/ai_usage_log.md` (what was asked, produced and checked, per phase) |
| Report and slides | `docs/report/` |
| Demo script | `docs/DEMO.md` |
| Optional demo GUI | `gui/` (`python3 gui/app.py`, see `gui/README.md`) |

## 7. Design decisions where the brief is silent

The lecturer does not answer clarification questions, so these choices are final. In the code each
one is marked `DESIGN DECISION (brief silent)`. The full table with justifications is in
`docs/FORMAT.md` section 11.

| Topic | Our choice |
|---|---|
| Hex | write lowercase, accept either case on read; salt = 64 hex, PBKDF2-SHA1 hash = 20 bytes = 40 hex |
| `passwd` | `username:saltHex:hashHex`, LF line endings (CR tolerated), mode 0600, duplicate username refused |
| `master.key` | 32 raw bytes: 16-byte key then 16-byte IV |
| Chunk file | IV (16 raw bytes) · next chunk name (21 bytes, NUL-padded, `NULL` for the last) · content size (uint32 big-endian) · ciphertext (1024 bytes, plaintext padded with zero bytes) = 1065 bytes |
| Chunk HMAC | HMAC-SHA256 with the chunk key over the whole chunk file (also protects IV, next pointer, size) |
| Meta file | `key=value` text lines, binary values as hex, encrypted with AES-128-CTR under the master key/IV |
| Empty file | 0 chunks, start = end = `NULL` |
| Write position | position > size is an error (-1); position = size appends |
| Master file list | `sefs.list`, lines `filename:sha256hexOfMetaFileBytes` |
| SEFS filenames | `[a-zA-Z0-9._-]`, 1-64 characters, not `.` or `..` |
| Program limit | 16 MiB per SEFS file, meta file and `sefs.list` |

## 8. Limitations

Part A (kept exactly as the brief specifies, documented in `docs/FORMAT.md` section 10):

- Every meta file is encrypted with the same master key **and the same master IV** under CTR, which
  reuses the keystream (NIST SP 800-38A requires unique counter blocks). A per-file IV is future work.
- The digests in `sefs.list` have no key, so someone who can write to the store can change a meta
  file and recompute its digest.
- `master.key` is stored next to the data it protects.

Part B (see the Limitations section of `ml/results/RESULTS.md`):

- The users and attacks are synthetic and were designed by us, so the results show feasibility, not
  real-world performance.
- The test set is small (10 users, 1,385 windows, 67 attack windows), and some scenarios have only 4-6
  test windows.
- There is one data split per run. The 5 seeds vary only the models' randomness, and with 5 seeds the
  Wilcoxon test cannot go below p = 0.0625.
- Low-and-slow exfiltration is the hardest scenario for the tree models and the ensembles (test
  recall 0.55-0.87).

## 9. Repository layout

```
src/ include/        C library (auth, format, file system, event log) and the sefs CLI
tests/               C tests, CLI test script, interoperability scripts
ml/                  Part B: simulate.py, features.py, train_eval.py, figures.py, run_part_b.sh, tests/
ml/results/          committed Part B results
docs/                FORMAT.md, DATA_DICTIONARY.md, DEMO.md, ai_usage_log.md
docs/report/         project report and presentation slides
gui/                 optional demo web page (Python standard library only)
run_all.sh           one-command build + test + demo
Makefile             make, make test, make valgrind, make ml-setup, make ml-test, make ml-run, make dist
```

The following are never committed or shipped: `passwd`, key files, `store/`, `ml/data/`, `.venv/`
and `build/`.
