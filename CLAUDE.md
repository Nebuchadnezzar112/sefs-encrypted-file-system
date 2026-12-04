# SEFS Group 4 - Project rules for Claude Code

## Project
UTAMU Master's Cryptosystems (MAIDS). Part A: Simulated Encrypted File System (SEFS) in C + OpenSSL
(100 marks: Part 1 auth 20, Part 2 simplified 30, Part 3 full 45, interoperability 5).
Part B (only after Part A passes all tests): hybrid ensemble ML detecting abnormal read/write
operations (25 marks). Research question: does an ensemble detect abnormal read/write behaviour
better than its individual models?

## Current status
- Part 1 (authentication): DONE. src/sefs_auth.c, src/sefs_format.c, tests/test_auth.c. 52 tests pass, valgrind clean.
- Part 2 (simplified SEFS): DONE. src/sefs_fs.c, src/sefs_keygen.c, tests/test_fs.c. 150 tests pass, valgrind clean. Git tag part2-simplified.
- Part 3 (full SEFS): DONE. Multi-chunk chain, tests/test_full.c (163 tests), valgrind clean. Git tag part3-full.
- Phase 6 (CLI + FORMAT.md + interop fixtures): DONE. build/sefs, tests/test_cli.sh (165 tests), valgrind clean. Git tag phase6-cli.
- Step 0 (design decisions final, PROVISIONAL wording removed): DONE.
- Phase 7 (metadata-only event logging for Part B): DONE. src/sefs_log.c, include/sefs_log.h,
  tests/test_log.c (118 tests), docs/DATA_DICTIONARY.md, FORMAT.md section 13. Logging off by default
  (env SEFS_EVENT_LOG). Measured overhead: +0.13% per small write (1000 writes each way).
- Phases 8-9 (Part B: simulator, features, models, results): DONE. ml/simulate.py, ml/features.py,
  ml/train_eval.py, ml/figures.py, ml/run_part_b.sh (--small / full), ml/tests (pytest, `make ml-test`,
  run by `make test` when .venv exists). Results in ml/results/ (RESULTS.md auto-generated).
  Setup: `make ml-setup` (pinned ml/requirements.txt in .venv).
- Next: packaging + report + slides.

## Environment
Windows + WSL2 Ubuntu. Project at ~/sefs-group4. Build with `make`, `make test`, `make valgrind`, `make clean`.
Objects and test binaries go in build/. Link with -lcrypto. Compile flags: -std=c11 -Wall -Wextra -Werror.

## Working rules
- Build in phases. Never start a phase until the previous phase's tests pass.
- The user is a beginner in C: after each step, explain what you built in plain language.
- Do not rewrite or delete working code from earlier phases; extend it. Keep the 5 Part 1 functions unchanged.
- Use OpenSSL EVP APIs only. Never write custom crypto. Never replace crypto with AI.
- Check every return value, validate every input, free every allocation (valgrind must be clean).
- Return 1 = OKAY, -1 = ERROR; functions returning char* return NULL on error.
- Use CRYPTO_memcmp for comparing MACs/hashes and OPENSSL_cleanse for wiping keys.
- Rewrite files atomically (temp file in same directory + rename()).
- Never commit passwd, key files, store/ or ml/data/. Keys are generated at run time.
- Report only measured results. Never invent numbers.
- Append a short entry to docs/ai_usage_log.md after each phase (what was asked, produced, checked).

## Fixed specification (from lecturer brief - do not change)
- Username: [a-zA-Z0-9], length 6-31. Password: [a-zA-Z0-9@#$%&*()-+=], length 9-31.
- Salt: 32 random bytes per password (RAND_bytes). Hash: PKCS5_PBKDF2_HMAC_SHA1, 20000 iterations.
- passwd line: username:saltHex:hashHex
- Master key and IV: 128-bit each, random, binary master key file (lecturer supplies sample file,
  loader and generator - use them when available).
- Chunk key: 128-bit random per chunk. Chunk IV: 128-bit random. Cipher: AES-128-CTR.
- Chunk HMAC: HMAC with EVP_sha256(). Meta digest: SHA256.
- Max 1024 bytes plaintext per chunk; pad with ASCII 0 to 1024; minimum number of chunks per file.
- Chunk names: random alphanumeric, max 20 chars, no spaces.
- Meta file F.meta: owner, number of chunks, file size, start chunk, end chunk,
  one entry per chunk: name, key, HMAC. Meta encrypted with master key and master IV (brief slide 12).
- Chunk file: IV (plaintext), next chunk name (NULL for last), content size, encrypted content.
- Simplified SEFS: 1 chunk per file, start chunk = end chunk, next = NULL.
- Master file list: one entry per file: filename and SHA256 digest of its meta file.
- Appending into a chunk with free space must reuse that chunk, not create a new one.
- Writing in the middle: shift following content, then write, then update chunks, HMACs, meta.

## Required functions (exact names)
Part 1: register_user(u,p,pFile), delete_user(u,p,pFile), is_user_valid(u,pFile),
        match_user(u,p,pFile), change_user_password(u,p,pn,pFile)
Part 2/3: create_file(u,p,filename), delete_file(u,p,filename), encrypt_file(u,p,filename),
        decrypt_file(u,p,filename,pfilename), read_from_file(u,p,filename,position,len) -> char*,
        write_to_file(u,p,filename,position,newcontent), file_size(u,p,filename),
        file_integrity_check(u,p,filename), system_health_check()
Every file function: validate inputs, authenticate (match_user), check ownership, handle errors, free memory.

## DESIGN DECISIONS (brief silent)
The lecturer will not answer clarification questions, so these choices are final. Full table with
justifications: docs/FORMAT.md section 11.
ALL byte-level format code lives ONLY in src/sefs_format.c / include/sefs_format.h.
Mark each with a // DESIGN DECISION (brief silent) comment plus a one-line justification.
1. Hex: write lowercase (matches OpenSSL), accept either case on read (interoperability).
   Salt = 64 hex chars, hash = 20 bytes = 40 hex chars (natural PBKDF2-HMAC-SHA1 output size).
2. passwd: LF line endings (CR tolerated on read), file mode 0600; duplicate username -> -1.
3. Master key file: 32 raw bytes = 16-byte key then 16-byte IV (brief: binary 128-bit key and IV; simplest).
4. Chunk file: IV(16 raw) | next name (21 bytes, NUL-padded, literal "NULL" for last) |
   content size (uint32 big-endian) | ciphertext (1024 bytes, padded plaintext encrypted).
5. Chunk HMAC = HMAC-SHA256(chunk key, IV || next name field || size field || ciphertext), stored hex in meta
   (whole chunk file: also protects IV, next pointer and size).
6. Meta plaintext: line-based "key=value" text, binary values as lowercase hex, then encrypted
   AES-128-CTR with master key/IV. Chunk keys are protected only by this meta encryption.
7. Empty file: 0 chunks, start = end = "NULL" (consistent with "minimum number of chunks").
8. Write at position > file size -> -1 (1/-1 convention). Position == file size -> append.
9. Master file list: store/sefs.list, lines "filename:sha256hexOfMetaFileBytes".
Known weakness to document in the report: reusing one master IV for every meta file under CTR
reuses keystream (NIST SP 800-38A). KEPT exactly as the brief specifies; documented as a limitation,
per-file IV listed as future work. Do not silently change the spec.

## Layout
src/ C sources, include/ headers, tests/ C tests (one test_<part>.c per part), build/ output,
store/ SEFS data (gitignored), ml/ Python Part B, docs/ reports and logs.

## Part B design (later phases)
Implemented in Phase 7 (src/sefs_log.c). When env var SEFS_EVENT_LOG names a file (e.g. store/events.csv),
SEFS appends one metadata-only CSV line per call to the nine file functions:
ts,user_pseudo,op,file_pseudo,position,length,bytes,result,duration_us
(pseudonyms = keyed HMAC-SHA256 from the master key; columns in docs/DATA_DICTIONARY.md, format in
docs/FORMAT.md section 13). Off when unset: behaviour identical to Part A.
Never log plaintext, passwords, keys, or plaintext-derived features (e.g. content entropy).
If env var SEFS_SIM_TIME is set, it is used as the timestamp (lets the simulator run a long timeline quickly).
Simulator (Python) drives the real SEFS through the `sefs` CLI: normal users + labelled attacks
(ransomware-like rapid overwrites, bulk sequential reads, off-hours activity, probing/denied
attempts, low-and-slow variants). 60-second windows per user. Features: volume, timing, file access
(distinct files, entropy of file-access distribution), outcomes, context (hour, deviation from baseline).
Models: Logistic Regression, Random Forest, XGBoost, threshold-rule baseline; Ensemble A = soft voting
(equal and validation-tuned weights); Ensemble B = stacking with LR meta-learner on out-of-fold predictions.
Split by unseen users AND later time with a gap; scalers fit on train only; threshold chosen on
validation then frozen; test set used once; 5 seeds.
Metrics: F1, PR-AUC, false alarms per 1000 windows, per-scenario recall, runtime overhead
(logging + features + inference). Ablation: drop one model, one feature group, or change window size.
