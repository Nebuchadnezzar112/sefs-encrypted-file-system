# AI usage log (required for the AI usage disclosure)

## 2026-11-30 - Phase 1: user authentication (Part 1)
- **Tool:** Claude (Anthropic), chat assistant.
- **Asked:** generate Part 1 of SEFS exactly to the lecturer's brief, applying safe-coding
  practices identified in the literature review.
- **Produced:** include/sefs_format.h, src/sefs_format.c, include/sefs_auth.h,
  src/sefs_auth.c, tests/test_auth.c, Makefile.
- **Literature-driven choices (no change to the specified format):** OpenSSL only
  (EncFS/eCryptfs audits, Hornby 2014a/b); constant-time hash comparison (CRYPTO_memcmp);
  memory wiping (OPENSSL_cleanse); atomic passwd rewrite via temp file + rename()
  (as gocryptfs does for password changes); passwd file mode 0600.
- **Human checks:** Ran make test (52 passed, 0 failed) and make valgrind (clean for test_auth) on my own WSL Ubuntu machine, 2 Dec 2026.

## 2026-12-02 - Phase 2: simplified SEFS (Part 2, one chunk per file)
- **Tool:** Claude Code (Anthropic, Claude Opus 5.5).
- **Asked:** build the simplified SEFS (9 file functions, key generator, formats, tests) to the
  fixed specification, without changing the five Part 1 functions.
- **Produced:** include/sefs_fs.h, src/sefs_fs.c, src/sefs_keygen.c, tests/test_fs.c; extended
  include/sefs_format.h, src/sefs_format.c and the Makefile. src/sefs_auth.c is unchanged.
- **Checked by the AI (measured):** `make test`: test_auth 52 passed, 0 failed; test_fs 150 passed,
  0 failed. `make valgrind`: clean for both; sefs_keygen also clean under valgrind. A one-off
  fault-injection run (not in the repository) made the meta or sefs.list update fail: the old
  content was restored and the health check still passed.
- **Choices where the brief is silent (please confirm):** encrypt_file reads from the current
  directory and replaces the content if the caller already owns the name; decrypt_file refuses to
  write inside the store; read_from_file shortens len at end of file, and returns "" at
  position == size; a missing sefs.list is unhealthy if any .meta file exists; a name whose
  .meta file exists but is not in sefs.list cannot be reused.
- **Known weaknesses for the report (specification not changed):**
  - One master IV for all meta files reuses CTR keystream (NIST SP 800-38A), also each time the
    same meta file is rewritten.
  - The sefs.list digests are unkeyed and CTR is malleable, so someone able to write to the store
    could alter a meta file and recompute its digest without being detected.
  - master.key is stored beside the data: whoever can read the store can decrypt everything.
  - Ownership is by username: deleting a user and re-registering the name gives access to the old files.
  - Chunk, meta and sefs.list are each replaced atomically, but not as a group. A crash in between
    can leave a file that fails its integrity check, with no automatic repair. There is no locking
    between processes running at the same time.
- **Human checks:** Ran make test (test_fs: 150 passed, 0 failed) and make valgrind (clean for test_auth and test_fs) on WSL Ubuntu, 2 Dec 2026. Confirmed Part 1 files unchanged (git diff empty) and no keys or store data in git status. Reviewed the Part 2 plan before approval.


## 2026-12-02 - Phase 3: full SEFS (Part 3, many chunks per file)
- **Tool:** Claude Code (Anthropic, Claude Opus 5.5).
- **Asked:** extend src/sefs_fs.c to many chunks per file (same 9 functions and signatures), with
  partial reads, append/insert that leave earlier chunks untouched, chain checks and tests.
- **Produced:** extended src/sefs_fs.c and include/sefs_fs.h; new tests/test_full.c; test_full added
  to the Makefile. In sefs_format.h/.c SEFS_CHUNK_DATA was only renamed to SEFS_CHUNK_SIZE (no layout
  change). src/sefs_auth.c is unchanged. Three Part 2 test cases that expected the 1024-byte limit
  now expect success.
- **Checked by the AI (measured):** `make test`: test_auth 52, test_fs 150, test_full 163 passed,
  0 failed. `make valgrind`: clean for all three. Six deliberate bugs were put in a throw-away copy
  (no next check, no size check, no HMAC check, no special case for a full last chunk, rewriting all
  chunks, no undo); test_full failed for each of them. One-off run on this machine: encrypting a
  16 MiB file (the cap) took 24.04 s and 1 MiB took 1.39 s; checking the 16 MiB file took 0.09 s
  and decrypting it took 0.10 s. Encryption is probably slower because each chunk file is fsync'ed
  (not profiled).
- **Choices where the brief is silent (please confirm):** inserting never rewrites chunks before the
  position, except that appending after a completely full last chunk rewrites that chunk (same name
  and key, new IV) because its next pointer changes; reading or writing needs only the chunks
  involved to be intact, the whole file is checked by file_integrity_check; size cap 16 MiB.
- **Known weaknesses for the report (specification not changed; those of Phase 2 still apply):**
  - Existing chunks are replaced in place under the same name. A crash in the middle of a write is
    detected by the integrity check but not repaired. Undo works only for errors, not for crashes.
  - Master IV reuse is more serious with many chunks (by reasoning, not demonstrated): chunk names
    are visible on disk, so known text in one meta file can reveal the keystream that hides chunk
    keys at the same offsets in another meta file.
  - No random access insert: inserting near the start of a large file rewrites all later chunks.
- **Human checks:** Ran make test (52 + 150 + 163 = 365 passed, 0 failed) and make valgrind (clean for test_auth, test_fs, test_full) on WSL Ubuntu, 2 Dec 2026. Confirmed Part 1 files unchanged (git diff empty) and no keys or store data in git status. Reviewed the Part 3 plan before approval.

## 2026-12-02 - Phase 6: command-line tool, format document, interoperability fixture
- **Tool:** Claude Code (Anthropic, Claude Opus 5.5).
- **Asked:** a `sefs` command-line tool over the existing library, docs/FORMAT.md, a fixture other
  groups can check, a script to verify a store, and tests. No change to the Part 1-3 functions.
- **Produced:** src/sefs_cli.c, docs/FORMAT.md, tests/test_cli.sh, tests/interop/make_fixture.sh,
  tests/interop/verify_store.sh, fixtures/group4/README.md (generated); additions to the Makefile and
  .gitignore. No existing file in src/, include/ or tests/ was changed (git diff against part3-full).
  `sefs keygen` reuses src/sefs_keygen.c, compiled a second time with its main() renamed.
- **Checked by the AI (measured):** `make test`: test_auth 52, test_fs 150, test_full 163, test_cli 165
  passed, 0 failed. `make valgrind`: clean for the three C test programs and for every sefs subcommand
  (test_cli.sh run through valgrind, 165 passed). The whole `make valgrind` took 3 min 50 s here. The
  worked example in FORMAT.md was checked from the document's own text with Python hashlib/hmac and the
  openssl command line, without our code. The default fixture tarball was unpacked elsewhere and
  verify_store.sh passed (health + 5 files).
- **Mistake found while testing:** the plan gave the chunk file size as 1061 bytes; it is 1065
  (16 + 21 + 4 + 1024). A test failed because of it; the test and FORMAT.md use 1065.
- **Choices where the request is silent (please confirm):** manifest lines are
  `user:password:filename:sha256`; after a failure the tool says either "login failed" (same text for
  unknown user and wrong password) or a file message (same text for missing and foreign file); `read` and
  `write -` refuse content with zero bytes because the library uses C strings (import/export handle it);
  `read` adds a newline only on a terminal.
- **Known weaknesses for the report:**
  - `register` must refuse a name that is taken, so it can reveal that a user exists.
  - From reading the code, not measured: login for an unknown user skips PBKDF2, so it should return
    faster than a wrong password. The messages are the same, the time is not. Fixing this means changing
    match_user (Part 1).
  - SEFS_PASSWORD is readable by the same Linux user and root (/proc/<pid>/environ), and typing it in a
    command line puts it in the shell history. The hidden prompt avoids both.
  - Text given as an argument to `sefs write` is visible in the process list; use `-` for private text.
  - No test with another group's store has been done yet.
- **Human checks:** Ran make test (test_cli: 165 passed, 0 failed) and make valgrind (clean for test_auth, test_fs, test_full and every sefs subcommand) on WSL Ubuntu, 2 Dec 2026. Confirmed core SEFS sources unchanged (git diff empty), checked the chunk file size in FORMAT.md (1065 bytes) against real fixture chunks, and checked that only the fixture README is tracked. Reviewed the Phase 6 plan.

## 2026-12-04 - Step 0 (design decisions final) and Phase 7: metadata-only event logging

- **Tool:** Claude Code (Anthropic, Claude Opus 5.5).
- **Asked:** (Step 0) the lecturer will not answer the clarification questions, so turn every
  "PROVISIONAL / pending lecturer" note into "DESIGN DECISION (brief silent)" with a one-line
  justification, and replace FORMAT.md's open-questions section with a design-decisions table.
  (Phase 7) opt-in, metadata-only event logging of the nine file functions for Part B, with tests,
  an overhead measurement, a FORMAT.md section and a data dictionary. No signature changes, no
  behaviour change with logging off, existing tests unchanged, no commit.
- **Produced:** Step 0: comment and document wording only in include/sefs_format.h, src/sefs_format.c,
  src/sefs_fs.c, docs/FORMAT.md (section 11 is now "Design decisions where the brief is silent"),
  CLAUDE.md. Phase 7: src/sefs_log.c, include/sefs_log.h, tests/test_log.c, docs/DATA_DICTIONARY.md,
  docs/FORMAT.md section 13; Makefile (sefs_log.c in SRC, test_log in TESTS, SEFS_LOG_BENCH_N=20 under
  valgrind). In src/sefs_fs.c the nine public functions were renamed to static `*_impl` functions
  with unchanged bodies, except that encrypt/decrypt/read/write each got one extra line reporting the
  number of bytes moved; new public wrappers with the original signatures call them and, only if
  SEFS_EVENT_LOG is set, log one line. A failure is classified by re-running the existing checks
  (classify_failure), never by changing the return value.
- **Checked by the AI (measured):** `make clean && make test`: test_auth 52, test_fs 150, test_full 163,
  test_log 118, test_cli 165 passed, 0 failed. test_auth/test_fs/test_full/test_cli.sh are unchanged
  (git diff empty). Overhead, 1000 small (10-byte) appends each way, alternating blocks of 50:
  logging off 17.750 s (17.750 ms per write), logging on 17.773 s (17.773 ms per write), difference
  +0.023 ms per write (+0.13 %); the logger call alone measured 10.5 us per event. The time per write is
  dominated by PBKDF2 (20000 iterations), so the difference is within run-to-run noise: an earlier
  50-write run measured -8 %. A real `sefs` CLI run produced the example lines in FORMAT.md section 13
  (file mode -rw-------). `make valgrind`: clean for test_auth, test_fs, test_full, test_log (benchmark cut to 20 writes under
  valgrind) and every sefs subcommand (test_cli.sh under valgrind, 165 passed).
- **Mistakes found while testing:** the first test run had 7 failures, all in the test itself: the
  first event in a new log adds two lines (header + event) so "exactly one new line" must not count the
  header, and one expected file size forgot an earlier insert. The logger code was not changed for them.
  A first draft of the FORMAT.md example line had invented pseudonyms and duration; it was replaced by
  real output before finishing.
- **Choices where the request is silent (please confirm):** position/length are empty (not 0) when not
  applicable (all ops except read/write, or a negative/NULL argument); `create` on an existing name is
  `invalid`; `encrypt` with a missing source file is `not_found`; a malformed sefs.list is
  `integrity_fail`; `health` with no usable master.key is `error`, otherwise a failed health check is
  `integrity_fail`; `-` replaces a pseudonym when there is no name or no master key; an invalid
  SEFS_SIM_TIME is ignored (real clock) rather than copied, so it cannot inject CSV; names over 4096
  bytes are cut before pseudonymising; a symlink at the log path is not followed.
- **Known weaknesses for the report:**
  - With logging on, a failed call runs PBKDF2 a second time for classification (not counted in
    duration_us), so failures cost about twice as much CPU.
  - Two processes creating the log at the same instant could put one line before the header.
  - Pseudonyms depend on master.key: a new key gives new pseudonyms; anyone with master.key can test
    guessed names.
  - Timing (duration_us) and exact byte counts are metadata that could leak something about file
    sizes to whoever can read the log; the file is 0600.
- **Human checks:** Ran make test (all suites 0 failed) and make valgrind (clean for test_auth, test_fs, test_full, test_log and every sefs subcommand) on WSL Ubuntu, 4 Dec 2026. Measured logging overhead +0.13% per small write. Confirmed no logs, keys or store data in git status. Reviewed the Phase 7 summary and its listed choices.

## 2026-12-04 - Phases 8-9: Part B simulator, features, models and results

- **Tool:** Claude Code (Anthropic, Claude Opus 5.5).
- **Asked:** build Part B in Python under ml/ only (no C code or C test changes): a simulator that drives
  the real `build/sefs` CLI (about 40 users, 21 days, roles, benign hard cases, five labelled attack
  scenarios, labels in a separate file, same pseudonyms as the C log), window features (volume, timing,
  file, outcome, context with a past-only per-user baseline), a user + time split with a gap, LR / RF /
  XGBoost / rule baseline, soft-voting and stacking ensembles, thresholds frozen on validation, 5 seeds,
  metrics, paired and McNemar tests, ablation, figures readable in black and white, an auto-generated
  RESULTS.md, pytest tests, Makefile targets, pinned requirements and run_info.json.
- **Produced:** ml/requirements.txt (pinned), ml/common.py (pseudonym rule, split, calendar),
  ml/simulate.py, ml/features.py, ml/train_eval.py, ml/figures.py, ml/run_part_b.sh (`--small`, full,
  `--out`), ml/tests/ (13 pytest tests), ml/results/ (metrics.csv, metrics_per_seed.csv,
  per_scenario.csv, ablation.csv, stats.json, run_info.json, RESULTS.md, 4 PNG figures). Makefile:
  `ml-setup`, `ml-test`, `ml-run`; `make test` runs ml-test only if .venv exists. docs/DATA_DICTIONARY.md:
  labels.csv and every feature. .gitignore: .pytest_cache/.
- **Checked by the AI (measured):** `make ml-setup` installed the pinned versions (numpy 2.2.6,
  pandas 2.2.3, scipy 1.15.3, scikit-learn 1.6.1, xgboost 2.1.4, matplotlib 3.10.3, pytest 8.3.5) on
  Python 3.12.3. `make ml-test`: 13 passed (58 s). Full `ml/run_part_b.sh`: 4 min 32 s in total
  (simulate 114.6 s for 32,334 events with 11 worker processes, 285 events/s, 0 unexpected failures;
  features 4.9 s; train/evaluate + ablation 150.7 s; figures 0.6 s). `make test`: test_auth 52,
  test_fs 150, test_full 163, test_log 118, test_cli 165 passed, 0 failed, then the 13 ml tests passed.
  `make valgrind`: clean for all four C test programs and every sefs subcommand. `git diff` of src/,
  include/, tests/ is empty. ml/data, store/ and .venv are ignored by git; store/sim is deleted after the run.
- **Result (from ml/results/RESULTS.md, final full run after the split fix):** best individual model on
  validation = XGB (test F1 0.910 ± 0.016, PR-AUC 0.978), best ensemble on validation = soft voting with
  tuned weights, EnsA-tuned (test F1 0.913 ± 0.009, PR-AUC 0.980). Paired t-test p = 0.522, Wilcoxon
  p = 0.438, bootstrap 95 % interval of the F1 difference [-0.015, 0.036], McNemar significant for 0 of
  5 seeds: the ensemble is NOT shown to be better. Looking at test scores only for transparency (not
  used for any choice), EnsA-equal had the highest mean test F1 (0.936) and EnsB-stack 0.934. In the
  ablation, dropping the context (-0.121 F1 for EnsA-tuned), volume (-0.088) or outcome (-0.085)
  features hurts most; 30 s windows scored higher for EnsA-tuned (+0.019) but lower for XGB (-0.036).
  Final run: 32,040 events, 21,466 windows (484 attack), simulate 1229.9 s with 11 workers (26 events/s;
  slower than the earlier 114.6 s run, not investigated), train/evaluate + ablation 176.1 s.
- **Mistakes found while testing:** (1) the first full run failed at once ("register failed"): the
  default store path was relative, and the workers run the CLI from their own directory; fixed by making
  the paths absolute. (2) The first planner guessed how many windows an attack covers and was too high
  (about 2 % attack windows instead of 3.5 %); it now generates each episode and counts its real
  windows. (3) Attacks first picked files from the end of the timeline, which might not exist on the
  attack day; they now replay creates/deletes up to that time. (4) A %-format error in the report
  generator. (5) The first "password never on the command line" test only searched the source code; it
  now records the real argv of every CLI call in a test run and checks that no password appears there.
  (6) The log had 43 more `size` events than planned: `sefs read` calls file_size itself when a read
  returns fewer bytes than requested (real CLI behaviour, kept, not a bug).
- **Choices where the request is silent (please confirm):** day 1 = Monday 23 March 2026, so the
  month-end exports (30-31 March) fall on days 8-9 (training period only; the test period has the weekly
  Friday report exports instead); split about 55 % fit / 20 % validation / 25 % test users, with roles
  assigned within each group; each worker process has its own store (same master.key) because sefs.list
  is read-modify-write; the victim's own actions from 2 min before to 2 min after an attack are removed so
  labels describe the attacker; models are trained on the fit users only (not refit on fit + validation);
  the 5 seeds vary model randomness, not the data; the best models are chosen by validation F1, not test
  F1; the rule baseline is an OR of five thresholds tuned on validation; the drop-a-base-model ablation
  uses equal weights; `--small` uses 2 seeds and 100 trees.
- **Known weaknesses for the report:**
  - Synthetic data: we designed both users and attacks, so results show feasibility, not real-world
    performance.
  - Small test set (10 users, 1,385 windows, 67 attack windows); ransomware has 4 and exfiltration 6
    test windows, so their recall is coarse. Test attack share is 4.8 % (fit 3.8 %, validation 4.1 %).
  - Low-and-slow exfiltration is the hardest scenario for the tree models and ensembles (test recall
    0.56-0.80 for RF, XGB and the ensembles): one export every few minutes looks like normal work in a
    60 s window.
  - The master key is random per run (project rule), so pseudonyms differ between runs; the split is
    fixed by the simulation seed (see the fix below), so only keys and pseudonyms change.
  - With 5 seeds the Wilcoxon test cannot go below p = 0.0625.
- **Fix after review (reproducible split):** the user split was a seeded shuffle of pseudonyms, so it
  changed with every new master key. It is now made on the simulator's user index with the simulation
  seed; the simulator writes ml/data/users.csv (user_index,user_pseudo, gitignored) and train_eval.py
  splits through it. Keys stay random. New test ml/tests/test_reproducible.py runs `--small` twice with
  fresh master keys and checks: no shared pseudonyms, the same user indices in each group, identical
  label counts (episodes and labelled windows per user index and scenario). `make ml-test`: 14 passed.
  RESULTS.md now says "the split is fixed by the seed; only master keys and pseudonyms differ between runs".
- **Human checks:** Ran make ml-test (14 passed), make test (all C suites 0 failed) and the full pipeline on WSL Ubuntu, 4 Dec 2026. Read RESULTS.md: the validation-selected ensemble (EnsA-tuned, F1 0.913) is not significantly better than the validation-selected individual model (XGB, F1 0.910; paired t-test p = 0.52, McNemar significant in 0 of 5 seeds). Checked thresholds were chosen on validation, splits keep users and days separate, and limitations are stated. Requested and verified the reproducible-split fix.

## 2026-12-04 - Packaging: README, run_all.sh, demo script, make dist; log fixes

- **Tool:** Claude Code (Anthropic, Claude Opus 5.5).
- **Asked:** update the Phases 8-9 log entry to the final RESULTS.md numbers; make the run_info.json
  dirty check ignore ml/results/; write README.md for the lecturer, a one-command run_all.sh (build,
  tests, valgrind, scripted CLI demo with tamper detection, Part B --small), docs/DEMO.md (2-minute
  class demo) and `make dist` (zip from `git archive HEAD`); verify the zip in a fresh directory.
- **Produced:** README.md, run_all.sh, docs/DEMO.md, `make dist` target (dist/ gitignored).
  ml/figures.py: "dirty" now means tracked files changed outside ml/results/ (untracked files ignored).
  Phases 8-9 entry: Result and Human checks updated; the stale test-set size and low-and-slow recall in
  its weaknesses list corrected to the final run. No C code, C tests or Part B results were changed.
- **Checked by the AI (measured):** `make test`: 52 / 150 / 163 / 118 / 165 passed, 0 failed, 14 pytest
  passed. `./run_all.sh` in the repo: build, make test, make valgrind (clean), CLI demo and Part B
  --small all PASS. Dirty check: an edit inside ml/results/ plus an untracked file -> not dirty; an edit
  in src/ -> dirty. Each DEMO.md command was rehearsed once in a temporary store.
- **Mistakes found while testing:** (1) the first demo draft read bytes 0-9 of the tampered file and
  expected a failure, but `read_from_file` checks only the chunks that overlap the requested range, so
  the read succeeds if the damaged chunk is a different one (correct behaviour: tampered bytes are never
  returned). The demo now reads the whole file. (2) The draft said `sefs health` names the bad file; it
  only reports that the store is not healthy. Wording fixed.
- **Note:** ml/results/run_info.json still says `"dirty": true`. It was written by the earlier full run
  (before this fix), and the full pipeline (about 24 minutes) was not rerun for packaging.

## 2026-12-04 - Optional demo GUI (gui/)

- **Tool:** Claude Code (Anthropic, Claude Opus 5.5).
- **Asked:** an optional local web GUI using only the Python standard library (http.server) on
  localhost:8080. It drives the existing build/sefs CLI with SEFS_STORE set to a temporary demo store and
  the password only in SEFS_PASSWORD. It has buttons for keygen, register, create, write, read, size,
  check, health and tamper; a store view with the chunk chain and a 64-byte hex dump; green/red status
  with the exact command; and a Part B results tab. Plus gui/README.md, a DEMO.md section and a curl
  smoke test in `make test`. No changes to src/, include/, tests/ (existing files) or ml/; no commit.
- **Produced:** gui/app.py (server), gui/index.html (one page, inline CSS/JS, no external URLs),
  gui/README.md, tests/test_gui.sh (35 checks), a `make test` line for it, a GUI section in docs/DEMO.md,
  README.md (GUI row in the test table, total 697, curl in the apt line, layout entry).
- **Choices where the request is silent (please confirm):** `sefs` has no read-only command that prints
  a file's chunk chain, and adding one would change src/, so the chain view does not read the meta. The
  GUI notes which chunk files appear while it writes a file and draws them in that order; the page says
  that order and start/end are "as observed". Tested first: a write keeps existing chunk names and only
  adds new ones, and delete removes the file's chunks, so the attribution holds for files made in the
  page. Tamper inverts 8 bytes at offset 500 (always a real change). Text is sent to `sefs write` on stdin
  ("-"), not as an argument. Server bound to 127.0.0.1 (reachable from Windows under WSL NAT localhost
  forwarding); requests must be addressed to localhost, and actions must be JSON POSTs (blocks
  cross-site form posts and DNS rebinding). A "Delete file" button was added (not requested).
- **Checked by the AI (measured):** `make test`: test_auth 52, test_fs 150, test_full 163, test_log 118,
  test_cli 165, test_gui 35 passed, 0 failed; 14 pytest passed. The test's password check detects a sample
  file that contains the password. `python3 gui/app.py` served the page on port 8080.
  `git diff` of src/, include/, existing tests/ files and ml/*.py is empty.
- **Human checks:** (to be completed by the student)

## 2026-12-17 - Publishing to GitHub: check of the project, colour charts, report update

- **Tool:** Claude (Anthropic, Claude Opus 5.5), in the Claude app, working on a copy of the project.
- **Asked:** check the whole project, put it on GitHub, run it and redraw the report charts in colour, and
  explain in the report how the models were tested and whether the ensemble beats the individual models.
- **Produced:** ml/figures.py (colour charts with one colour per model, a new chart f1_per_seed.png, and
  `--charts-only`), ml/results/test_scores_first_seed.csv (scores and labels only, no names), README.md,
  docs/DEMO.md (numbers), docs/report/ (report and slides).
- **Results used:** ml/results/ now holds the full run of 2026-12-04 17:48 (commit c784136, clean tree). It
  replaces the 17:06 run (F1 0.913 against 0.910, p = 0.522), which was made with uncommitted changes and
  whose data was overwritten. The conclusion is the same: not significantly better.
- **Checked by the AI (measured):** `./run_all.sh`: all steps passed (52 / 150 / 163 / 118 / 165 / 35 and 14
  pytest, valgrind clean). Retraining on the saved data gave identical metrics, per-scenario and ablation
  tables. A third full run from the simulation onwards gave EnsA-tuned 0.910, XGBoost 0.896, p = 0.051,
  EnsA-equal 0.930, EnsB-stack 0.935. No real keys or passwords were found in the files or git history.
- **Privacy:** at the student's request, the published copy shows the registration number instead of the
  student's name and email, in the report and in the git author fields. This changed the commit hashes,
  so the hash recorded in ml/results/ was updated to match. File contents of earlier commits are unchanged.
- **Human checks:** (to be completed by the student)
