# SEFS Group 4 - event log data dictionary

The event log is the raw dataset for Part B (anomaly detection over read/write behaviour).
It is written by `src/sefs_log.c` when the environment variable `SEFS_EVENT_LOG` names a file;
format details and privacy design are in `docs/FORMAT.md` section 13.

- File: CSV, comma separator, no quoting (no field can contain a comma), LF line endings, mode 0600.
- First line: the header below, written once when the file is created.
- One row = one call to one of the nine SEFS file functions (success or failure).
- An empty field means "not applicable" (not zero). Read it as missing (NaN in pandas).

    ts,user_pseudo,op,file_pseudo,position,length,bytes,result,duration_us

## Columns

| # | Column | Type | Units | Allowed values | Meaning |
|---|---|---|---|---|---|
| 1 | `ts` | decimal number, exactly 3 decimals | seconds since 1970-01-01 UTC (Unix time) | >= 0 | When the call finished. If `SEFS_SIM_TIME` is set to a valid non-negative number, that value instead (simulated time) |
| 2 | `user_pseudo` | string | - | 16 lowercase hex characters, or `-` | Keyed pseudonym of the user name the caller gave (also for unknown or invalid names). `-` for `health` (no user) or if `master.key` cannot be read |
| 3 | `op` | category | - | `create`, `delete`, `encrypt`, `decrypt`, `read`, `write`, `size`, `check`, `health` | Which function was called (see table below) |
| 4 | `file_pseudo` | string | - | 16 lowercase hex characters, or `-` | Keyed pseudonym of the SEFS file name the caller gave. `-` for `health` or if `master.key` cannot be read |
| 5 | `position` | integer or empty | bytes (offset from the start of the file) | >= 0, or empty | Requested position. Only for `read` and `write`; empty for other ops and when the caller passed a negative position |
| 6 | `length` | integer or empty | bytes | >= 0, or empty | Requested length: `len` for `read`, length of `newcontent` for `write`. Empty for other ops, a negative `len`, or NULL content |
| 7 | `bytes` | integer | bytes | >= 0 | Bytes actually transferred: returned by `read`, inserted by `write`, stored by `encrypt` (source file size), written out by `decrypt` (file size). Always 0 for `create`, `delete`, `size`, `check`, `health`, and for every failure |
| 8 | `result` | category | - | `ok`, `auth_fail`, `not_owner`, `not_found`, `integrity_fail`, `invalid`, `error` | Outcome (see table below) |
| 9 | `duration_us` | integer | microseconds | >= 0 | Monotonic time spent inside the function itself, mostly the PBKDF2 password check (measured on our WSL2 test machine: 5-21 ms per call in a CLI demo, mean 17.8 ms per small write in the test_log benchmark). Excludes the failure classification |

## `op` values

| Value | Function |
|---|---|
| `create` | `create_file(u, p, filename)` |
| `delete` | `delete_file(u, p, filename)` |
| `encrypt` | `encrypt_file(u, p, filename)` |
| `decrypt` | `decrypt_file(u, p, filename, pfilename)` (the output path is not logged) |
| `read` | `read_from_file(u, p, filename, position, len)` |
| `write` | `write_to_file(u, p, filename, position, newcontent)` |
| `size` | `file_size(u, p, filename)` |
| `check` | `file_integrity_check(u, p, filename)` |
| `health` | `system_health_check()` |

## `result` values

Decided in this order; the first that applies wins.

| Value | When |
|---|---|
| `ok` | The function succeeded (returned 1, a size >= 0, or a non-NULL string) |
| `invalid` | Bad arguments: invalid file name, negative position or length, NULL content, empty or in-store output path, source file inside the store; `create` on a name that already exists; `read`/`write` at a position beyond the end of the file |
| `auth_fail` | The user name / password pair did not authenticate (unknown user, wrong password, or a name or password that breaks the format rules) |
| `not_found` | No SEFS file with that name; for `encrypt`, no source file with that name in the current directory |
| `not_owner` | The file exists but belongs to another user |
| `integrity_fail` | The file list is malformed, the meta file is missing or does not match its digest, or (for `read`, `write`, `decrypt`, `check`) a chunk is missing, altered or out of order. For `health`: some file failed its check |
| `error` | Any other failure (for example an I/O error, or `health` with no usable `master.key`) |

## Not in the log, on purpose

Plaintext and anything computed from it (for example content entropy), passwords, keys, real user
names, real file names, the `decrypt_file` output path. Behavioural features for Part B (volume,
timing, distinct files, entropy of the file-access distribution, failure rates, hour of day) are
computed later from these columns only.
