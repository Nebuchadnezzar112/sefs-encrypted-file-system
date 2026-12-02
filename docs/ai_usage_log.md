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
- **Human checks:** [student to fill in: read each function, ran `make test` and
  `make valgrind` on own machine, results: ...]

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
- **Human checks:** [student to fill in: read each function, ran `make test` and
  `make valgrind` on own machine, results: ...]
