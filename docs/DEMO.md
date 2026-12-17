# SEFS Group 4 - 2-minute live demo

Run from the repository root after `make`. One person types and one person talks. The times are
targets; the whole script fits in about 2 minutes. If time is short, skip steps 4 and 9.

**Before class (not shown):** `make && make test` once. Open a terminal with a large font in the repo.

| # | Type | Say | ~s |
|---|---|---|---|
| 1 | `export SEFS_STORE=/tmp/sefs-demo; rm -rf $SEFS_STORE`<br>`read -rs SEFS_PASSWORD && export SEFS_PASSWORD`<br>(type a password such as `Class#2026demo`, then Enter: nothing is shown) | "We use a fresh store. The password goes into an environment variable or a hidden prompt, never onto the command line, where it would show up in the process list and the shell history." | 10 |
| 2 | `build/sefs keygen` | "This creates the store and a random 128-bit master key and IV, 32 raw bytes, with OpenSSL's RAND_bytes." | 8 |
| 3 | `build/sefs register alice2024`<br>`head -1 $SEFS_STORE/passwd` | "Registration stores username, a 32-byte random salt and a PBKDF2-HMAC-SHA1 hash with 20,000 iterations. The password itself is never stored." | 12 |
| 4 | `SEFS_PASSWORD=WrongPass1 build/sefs size alice2024 x.txt; echo exit=$?` | "A wrong password fails authentication. Every file function calls match_user first and checks ownership." | 8 |
| 5 | `build/sefs create alice2024 report.txt`<br>`head -c 2500 /dev/zero \| tr '\0' A \| build/sefs write alice2024 report.txt 0 -`<br>`ls -l $SEFS_STORE` | "We write 2,500 bytes. The maximum is 1,024 bytes of plaintext per chunk, so we get three chunk files with random 20-character names, each 1,065 bytes on disk: IV, next-chunk name, size, and the encrypted 1,024-byte block. Each chunk has its own random AES-128-CTR key and IV. The meta file is encrypted with the master key." | 20 |
| 6 | `build/sefs write alice2024 report.txt 1024 "<<HELLO CLASS>>"`<br>`build/sefs read alice2024 report.txt 1015 30; echo` | "Writing in the middle shifts the following content, then re-encrypts the affected chunks and updates their HMACs and the meta. This read crosses the border between chunk 1 and chunk 2." | 15 |
| 7 | `build/sefs size alice2024 report.txt`<br>`build/sefs check alice2024 report.txt` | "The size is now 2,515. The integrity check recomputes the SHA-256 of the meta file against the master file list, and the HMAC-SHA256 of every chunk with its key." | 12 |
| 8 | `f=$(find $SEFS_STORE -size 1065c \| head -1)`<br>`head -c 8 /dev/zero \| dd of=$f bs=1 seek=500 conv=notrunc status=none`<br>`build/sefs check alice2024 report.txt; echo exit=$?`<br>`build/sefs read alice2024 report.txt 0 2515; echo exit=$?` | "Now an attacker overwrites 8 bytes inside a chunk file on disk. The HMAC no longer matches, so the check fails, and any read that touches the damaged chunk is refused. A read only checks the chunks it needs, so it never returns tampered bytes." | 20 |
| 9 | `build/sefs health; echo exit=$?` | "The system health check verifies every file in the store and reports that the store is not healthy." | 8 |
| 10 | (show `ml/results/f1_bars.png` or the RESULTS.md table) | "Part B: SEFS can log metadata only, with no content and no keys. We simulated 40 users with attacks and compared single models with ensembles. The tuned ensemble reached F1 0.917 and the best single model, XGBoost, 0.904. That difference is not statistically significant (paired t-test p = 0.13), so we do not claim that the ensemble is better." | 15 |

**Cleanup:** `unset SEFS_PASSWORD; rm -rf /tmp/sefs-demo`

**Backup:** if anything goes wrong live, run `./run_all.sh --no-valgrind`. Its step 4 runs the same
demo automatically and checks every result.

## Optional: the same demo in the GUI

For an audience that prefers a picture to a terminal: `make && python3 gui/app.py`, then open
http://localhost:8080 (works from the Windows browser under WSL). See `gui/README.md`.

| # | Click | Say |
|---|---|---|
| 1 | **New store (keygen)**, type user `alice2024` and a password, **Register user** | "Each button runs the real `sefs` tool. The exact command is shown, with the password hidden: it goes in an environment variable." |
| 2 | **Create file**, **Fill 2500 chars**, **Write text** | "The store view now shows three chunk files of 1,065 bytes, drawn as a chain." |
| 3 | Click a chunk box | "Its first bytes: the random IV, the next pointer, the size, then ciphertext. The text was only A's, but the ciphertext looks random." |
| 4 | **Read** (position 1014, length 20) | "This read crosses the border between chunk 1 and chunk 2." |
| 5 | **Integrity check**, **Health check** | "Both lights are green." |
| 6 | **Tamper a chunk**, then **Integrity check** and **Health check** | "8 bytes changed on disk: the HMAC no longer matches and both lights turn red." |
| 7 | **Part B results** tab | "The metrics table and charts from ml/results." |
