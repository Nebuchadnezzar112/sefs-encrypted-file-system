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
