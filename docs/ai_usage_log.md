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
