# SEFS Group 4 - on-disk format

This document is meant to be enough to write a compatible reader or writer in any language.
In our code the layouts are in `src/sefs_format.c`; encryption and HMAC are in `src/sefs_fs.c`.

**[DESIGN DECISION]** marks our own choice where the brief is silent. These choices are final;
section 11 lists each one with its justification. Everything else comes from the brief.

Conventions: offsets and sizes are in bytes and start at 0. "Hex" means two characters per byte,
written in lowercase and accepted in either case when read **[DESIGN DECISION]**. Text is ASCII and
lines end with LF (0x0A). "Alphanumeric" is `[a-zA-Z0-9]`.

## 1. Store directory

One flat directory holds everything:

| Name | Content | Section |
|---|---|---|
| `passwd` | users, text | 3 |
| `master.key` | master key and IV, 32 raw bytes | 4 |
| `sefs.list` **[DESIGN DECISION]** | master file list, text | 5 |
| `<filename>.meta` | one encrypted meta file per SEFS file | 6 |
| `<chunk name>` | one file per chunk, no extension | 7 |

All files are created with mode 0600. A name ending in `.tmp` plus six random characters is a
leftover of an interrupted atomic write and is ignored by readers. A new store contains only
`master.key`; `passwd` and `sefs.list` appear when first needed. A missing `sefs.list` is valid only
if there is no `.meta` file. An empty `sefs.list` means "no files".

## 2. Names

| Item | Rule |
|---|---|
| Username | alphanumeric, 6-31 characters |
| Password | alphanumeric or one of `@#$%&*()-+=`, 9-31 characters |
| SEFS filename **[DESIGN DECISION]** | alphanumeric or `.` `_` `-`, 1-64 characters, not `.` or `..` |
| Chunk name | alphanumeric, 1-20 characters, not the reserved word `NULL` |

Our writer picks chunk names of exactly 20 random characters, each equally likely, that are not in
use in the store. Readers must accept any length from 1 to 20.

## 3. `passwd`

One line per user:

    username:saltHex:hashHex LF

| Field | Meaning | Length |
|---|---|---|
| saltHex | 32 random bytes, new for every password | 64 hex characters |
| hashHex | PBKDF2 output, 20 bytes **[DESIGN DECISION]** | 40 hex characters |

    hash = PBKDF2-HMAC-SHA1(password bytes without NUL, the 32 RAW salt bytes, 20000 iterations, 20 bytes)

The salt goes into PBKDF2 as raw bytes, not as hex text. **[DESIGN DECISION]** LF endings (a CR before LF
is tolerated on read); a username may appear only once; malformed lines are skipped on login.

## 4. `master.key` **[DESIGN DECISION]**

Exactly 32 raw bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 16 | master key (AES-128) |
| 16 | 16 | master IV |

## 5. `sefs.list` (master file list)

One line per SEFS file, in no required order, no duplicates:

    filename:digestHex LF

`digestHex` is 64 hex characters: SHA-256 of the bytes of `<filename>.meta` **as stored on disk, i.e.
encrypted** **[DESIGN DECISION]**. A trailing CR is tolerated. Any malformed or duplicate line makes the
whole list invalid.

## 6. `<filename>.meta`

### Plaintext **[DESIGN DECISION]**

ASCII lines `key=value` LF, with no spaces, no blank lines, no NUL, nothing after the last line, and
exactly in this order:

| Key | Value |
|---|---|
| `owner` | username |
| `chunks` | number of chunks n, decimal |
| `size` | file size in bytes, decimal |
| `start` | name of the first chunk, or `NULL` |
| `end` | name of the last chunk, or `NULL` |

then for each chunk i = 0 .. n-1 in file order (i is decimal without padding):

| Key | Value |
|---|---|
| `chunk.<i>.name` | chunk name |
| `chunk.<i>.key` | 16-byte chunk key, 32 hex characters |
| `chunk.<i>.hmac` | 32-byte chunk HMAC, 64 hex characters |

Rules checked by the reader: n = size / 1024 rounded up; `start` is the name of chunk 0 and `end`
the name of chunk n-1.

### Encryption

    meta file = AES-128-CTR(master key, initial counter block = master IV, plaintext)

The 16-byte IV is the complete first counter block, incremented as a 128-bit big-endian number
(OpenSSL `EVP_aes_128_ctr`). No header, no padding, and the IV is not stored in the file: the meta
file is exactly as long as its plaintext. Every meta file starts again from the same master IV.

## 7. Chunk file **[DESIGN DECISION]**

Always exactly **1065** bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 16 | chunk IV, random, plaintext; new each time the chunk is written |
| 16 | 21 | name of the next chunk, ASCII, padded with 0x00; `NULL` (4E 55 4C 4C) for the last chunk. The last byte is always 0x00 |
| 37 | 4 | content size, unsigned 32-bit **big-endian**, 1..1024; must match the meta |
| 41 | 1024 | ciphertext |

    padded     = content followed by 0x00 bytes up to 1024
    ciphertext = AES-128-CTR(chunk key, initial counter block = chunk IV, padded)

The padding is the byte 0x00, not the character `0`. The size field tells which bytes are content.
Each chunk has its own random 128-bit key, stored only in the meta file. A rewritten chunk keeps its
name and key and gets a new IV.

Every chunk except the last is full (size 1024). The last one holds the rest. The files form a chain:
the next field of chunk i is the name of chunk i+1 in the meta. A file with one chunk (simplified
SEFS) has `start` = `end` and next = `NULL`.

## 8. Chunk HMAC **[DESIGN DECISION]**

    hmac = HMAC-SHA256(key = the 16-byte chunk key, message = IV || next field (21) || size (4) || ciphertext (1024))

The message is the complete chunk file, all 1065 bytes. The result is stored in the meta file, not in
the chunk file.

## 9. Empty file **[DESIGN DECISION]**

No chunk files. The meta plaintext is exactly:

    owner=<username>
    chunks=0
    size=0
    start=NULL
    end=NULL

It still has a `.meta` file and a line in `sefs.list`.

## 10. How to read a file, and limits

1. Check the password against `passwd`.
2. Find the file in `sefs.list`; compare SHA-256 of the meta file with the digest.
3. Decrypt and parse the meta; check that `owner` is the user.
4. For each chunk: compare its HMAC, then check next and size against the meta, then decrypt.
5. Join the first `size` bytes of every chunk.

Limits of our program, not of the format **[DESIGN DECISION]**: 16 MiB per SEFS file, per meta file and for
`sefs.list`.

Known weaknesses of the format, for the report:

- Under CTR, reusing the single master IV for every meta file reuses the keystream (NIST SP 800-38A
  requires unique counter blocks). This is kept exactly as the brief specifies and documented as a
  limitation; a per-file IV is listed as future work.
- The digests in `sefs.list` have no key, so someone who can write to the store can change a meta file
  and recompute its digest.
- `master.key` is stored next to the data it protects.

## 11. Design decisions where the brief is silent

The lecturer's brief does not fix these details and no clarification will be given, so the choices
below are final. They are marked **[DESIGN DECISION]** in this document and
`DESIGN DECISION (brief silent)` in the code. Other groups may have chosen differently.

| Topic | Our choice | Justification |
|---|---|---|
| Hex case | write lowercase, accept either case on read | matches OpenSSL's hex output; tolerant reading helps interoperability |
| PBKDF2 output length | 20 bytes (40 hex characters) | natural output size of PBKDF2-HMAC-SHA1 named in the brief |
| `passwd` details | LF line endings (CR tolerated), duplicate username refused | Linux norm; one user must map to one password |
| `master.key` layout | 32 raw bytes: 16-byte key then 16-byte IV (section 4) | brief says binary 128-bit key and IV; simplest layout |
| Chunk file and meta layout | sections 6 and 7 | holds every field the brief lists, in the brief's order |
| Chunk HMAC scope | the whole chunk file, keyed with the chunk key (section 8) | also protects IV, next pointer and size, stronger than ciphertext only |
| Chunk key protection | only by the meta encryption | the brief stores chunk keys in the meta and encrypts the meta |
| Empty file | 0 chunks, `start` = `end` = `NULL` (section 9) | consistent with "minimum number of chunks" |
| Write past the end | error (-1); position = size appends | consistent with the 1/-1 convention; no undefined gap content |
| Master file list | `sefs.list`, `filename:digestHex`, digest over the encrypted meta (section 5) | the list can be checked without the master key |
| SEFS filenames | `[a-zA-Z0-9._-]`, 1-64 characters, not `.` or `..` (section 2) | safe as a file name in one flat directory |
| One master IV for all meta files | **kept exactly as the brief specifies** | documented as a limitation (section 10); a per-file IV is future work |

## 12. Worked example

Real bytes from a throwaway store made with the `sefs` tool. The password and keys are public: **never
reuse them**. User `example1`, password `Example#Pass1`, file `hello.txt` with the 11 bytes
`Hello SEFS` LF.

`master.key` (32 bytes):

    8fb84d6fc90265e0cfb236406a33be4b5bbb27179af2cae40ef5e4bcc37eeeb3

`passwd`:

    example1:b784a0b40347a117eddde3d0c2020028ac567e16f0a6c513ba61260e5e7d880d:3b2b23ccc8633b978e6991df21dd5768d6a57d9f

`sefs.list`:

    hello.txt:e77c83b00039bb0b1e7f6df1e5c0753013d506368d37ebf3b46050de02c9fc70
    empty.txt:0f1cf775c2098d802b5ff54f28c3b6185cd0f8c8d633a3497b757c6d0343423b

`hello.txt.meta` as stored (241 bytes):

    bdfd1a1c98e7fc3776a1e47d0543fe0a5a8508bd207a55d2aaf833e47bc06a0ecf2a436569912b0a67c73840bfa5645b
    81483d0e0098453d5d4f41c9c5b870eaccef74fc46bbdaeb780b4c1185eb28e1f4757e6c19e5bfff35f96cab6a0163e3
    992e411844a4062f423dd26f5aa0899fbde5ee22024b51c2b73a4173b7995b7f0b83562560ccb396cd26b10693a95c77
    5e899e474403ebe539025493737e77fb4eea3f5f34caee692d99ae3060122bdde5a2f749b9c8a5917008ae1b1332c3bd
    b450b8f5b2d3461b8fcca583e2bbe64032f2d67ea7ed9af16f7268cd9eed2ba41f947717493412cd1b4237743d489c8f
    ac

The same file decrypted with the master key and IV:

    owner=example1
    chunks=1
    size=11
    start=NMiY612y4smv9ougzysn
    end=NMiY612y4smv9ougzysn
    chunk.0.name=NMiY612y4smv9ougzysn
    chunk.0.key=01a85d1ae668c2d4580ee28300de6738
    chunk.0.hmac=e907b95cc0815a2fb478df0a03afded77a36321910e33c7dab385d0ed003dca2

Chunk file `NMiY612y4smv9ougzysn`, header fields:

| Offset | Field | Bytes |
|---|---|---|
| 0 | IV | `50dc56f7641dacd044b2dc662c182113` |
| 16 | next = NULL | `4e554c4c0000000000000000000000000000000000` |
| 37 | size = 11 | `0000000b` |
| 41 | ciphertext, first 16 of 1024 bytes | `5894a8df0ebc07383f2fb5fa14e39472` |

The complete chunk file (1065 bytes):

    50dc56f7641dacd044b2dc662c1821134e554c4c00000000000000000000000000000000000000000b5894a8df0ebc07
    383f2fb5fa14e3947232b2cdb62a92a798b0bfcd9241cafcc97f7979141d630a69fbe99ebb5b1b8563198d5df3191bb2
    c72a4550e489e69009248ecd1ed6b5568b1ef7396bd8c90c47538fd91348b9e697b6af6521713a7b244fd5e804f55ab2
    ef3eefcc94d9fc68e74b57e05c79f28127b799cf026f60797630812a382efacda63e25722a29d96e2f1c81df0ac9cf3b
    01b42d092b6dede78d26b3d1f15769526a5334b936395d5e4274a769eced308551c2e21afe0e7b4e1bf9536b2225bb31
    2e56a9e1692e00952007c9d9b3ad793d9aa8980676bec2377a2c0e253340d1ee80d30352c46164ef22b55c6b2a8ade31
    d186cdddf3427988354cf0640e977870bff1aa6b1109aebf56334dd09fcbdaad5f3306d653ee53e7165f18ba6122e1cd
    a38752368125a8626b23985eebe087ac0150c85fff00c6ee0052d49d11d98c917d1ccce70596825ff985e7461a027ff2
    12f80c6a483799776ead9019ab34dc653936b97367f5f15ddf161da9ccde722dbd7b64707cccb816b31949c46b14f027
    379f3df74a7f8c60df62c9e9f53a6838c0f7dcb06e2b437cbb64f1f151fb6e6b3e1e484912bc468da22149a81b93dbd1
    d309b13457861764830488e0037ba3ee3a5df0d472f2e31e94b5cdcc9fe659ad1c8c7818eb0c7a13d722c701a53fe9aa
    6d207627bfdad210e765daa3194182f16cb41e78ca1d4e7d83dd636bc7afedc98a786df553dd00a6f661c30368b984c8
    6ab3251c0937d5d02ce7ca63aaa1fb458b8372935d612827e60587f5dff7dbb7d30cb0b2c15e1eeea4a02e86fc9a1965
    0624c03c9e42fb3ccaa1a270486a305dbb113aa2774c2fddb7abea30da56dc352086c878b8bb9079ac8215d01ac22ee3
    c37f2ab24736a0f235c5bebc10434ffa5f882a03475bbbec77d2a22466433c48f3936257713872a77d922a5623b20ca6
    e8b7681b4f67b27a09ab6a107f2b3d4bb49ffcf7c2d68ff5afa6f9405e8ff0d384b2fa63c10974c5332ed24d9ba9f1e3
    7c046a981daa10e5641dba6cea56ccc8a8a1c48a3d093996a1ce0104e6e6f6cf22838c8b9f58a44d1c88eee7f1abe804
    cca1539c145a2554fdb61888b757a4a8c804f15b8391ce1c3d9d649f1d8e01a5f618ea349f9c8f4d118ed9e97eda435a
    a2578391038d1028e63b57e9137b588ad1c8c4f48459af451dd92a715293776fdd7b511cb2f8d742348537aed6f4fbb1
    14c9c8771bee1ba89eb55a7247ae52f2bd129bdf4ec98e5cb0e7ca99c1a4ff93dd4df15e155852e245739a3c6fadf9a7
    e9be42174a6d02e203430eb31c18609b8aaa3848375579a5caffe119bb26926b096e88095dffb6ecfcfb3859dcf44e65
    49cff0183120335050429c484714d9c4e1759b2653353e80d0c6d5e599a739516ae540132c80f682524ddb7b57e7dc4c
    017be50bcb11e16a6a

The empty file `empty.txt`: `empty.txt.meta` as stored (51 bytes), then decrypted:

    bdfd1a1c98e7fc3776a1e47d0543fe0a5a8508bd207a54d2aaf833e47bc15177c83f506320e2300b42946b1fe9e11e7d
    a0720e

    owner=example1
    chunks=0
    size=0
    start=NULL
    end=NULL

Both meta files start with the same stored bytes, because both start with `owner=example1` and use the
same master IV. That is the keystream reuse of section 10, visible on disk.

To check the example with the OpenSSL command line, after saving the hex as files with `xxd -r -p`:

    # meta: decrypt, and compute the digest for sefs.list
    openssl enc -d -aes-128-ctr -K 8fb84d6fc90265e0cfb236406a33be4b -iv 5bbb27179af2cae40ef5e4bcc37eeeb3 -in hello.txt.meta
    openssl dgst -sha256 hello.txt.meta
    # chunk: compute the HMAC, then decrypt the content
    openssl dgst -sha256 -mac HMAC -macopt hexkey:01a85d1ae668c2d4580ee28300de6738 NMiY612y4smv9ougzysn
    tail -c +42 NMiY612y4smv9ougzysn | openssl enc -d -aes-128-ctr -K 01a85d1ae668c2d4580ee28300de6738 -iv 50dc56f7641dacd044b2dc662c182113 | head -c 11

## 13. Event log (Part B)

Not part of the store format: an optional, metadata-only audit trail used as the dataset for the
Part B anomaly detector. Code: `src/sefs_log.c`, hooked into the nine file functions in
`src/sefs_fs.c`. Column details: `docs/DATA_DICTIONARY.md`.

**Switching it on.** Logging is off unless the environment variable `SEFS_EVENT_LOG` holds a file path
(for example `store/events.csv`). With it unset or empty, no file is created and SEFS behaves exactly
as before. If `SEFS_SIM_TIME` holds a non-negative number, it is used as the timestamp instead of the
clock, so a simulator can replay a long timeline quickly.

**File.** CSV, ASCII, LF line endings, created with mode 0600. The creating call writes the header and
its own line in one `write()`; every later call opens the file with `O_APPEND` and writes its line with
one `write()`, so lines from concurrent processes do not interleave. A symbolic link at the log path is
not followed. Header:

    ts,user_pseudo,op,file_pseudo,position,length,bytes,result,duration_us

**One line per call.** Each call to `create_file`, `delete_file`, `encrypt_file`, `decrypt_file`,
`read_from_file`, `write_to_file`, `file_size`, `file_integrity_check` or `system_health_check` appends
exactly one line, whether it succeeds or fails. Real output of the `sefs` tool in a throwaway store
(`SEFS_SIM_TIME=1700000000.5` for the first four calls, the real clock for the last two):

    ts,user_pseudo,op,file_pseudo,position,length,bytes,result,duration_us
    1700000000.500,8c6be022e0004a59,create,5eeafc2556b50933,,,0,ok,14461
    1700000000.500,8c6be022e0004a59,write,5eeafc2556b50933,0,11,11,ok,21318
    1700000000.500,8c6be022e0004a59,read,5eeafc2556b50933,3,6,6,ok,5266
    1700000000.500,8c6be022e0004a59,size,5eeafc2556b50933,,,0,auth_fail,9247
    1796384745.738,8c6be022e0004a59,check,5eeafc2556b50933,,,0,ok,5591
    1796384745.749,8c6be022e0004a59,size,40a94c9b7428b3de,,,0,not_found,9239

(create `notes.txt`; write `hello world` at 0; read 6 bytes at 3; size with a wrong password; integrity
check; size of a file that does not exist.)

**Pseudonyms.** User and file names are never written. Each is replaced by

    k      = HMAC-SHA256(key = master key (16 bytes), message = "sefs-log-pseudonym-v1")
    pseudo = first 16 hex characters (lowercase) of HMAC-SHA256(key = k, message = name bytes)

The same name always gets the same pseudonym under the same master key; without the master key a
guessed name cannot be checked against the log. Unknown or invalid names are pseudonymised the same
way (names longer than 4096 bytes are cut there first). `-` is written when there is no name
(`system_health_check`) or `master.key` cannot be read.

**Result classification.** After a failure, SEFS repeats its checks in the same order as the real
gate (inputs, password, file list, meta digest, owner, position, chunks) to name the cause. This
only labels the log line; the function's return value has already been decided and is not changed.

**Never logged:** plaintext, anything derived from content, passwords, keys, real user names, real
file names, the output path of `decrypt_file`.

**Failures of the logger** (cannot open or write the file, no master key) are ignored silently and
`errno` is restored: logging can never change a function's result.

**Known limits.**

- If two processes create the log at the same moment, the second may append its line before the
  first writes the header line (only possible for the very first line).
- Pseudonyms change when `master.key` changes, so logs from different stores cannot be joined.
- A failed call is classified by repeating the checks, so a wrong password costs a second PBKDF2 run
  when logging is on. `duration_us` measures only the operation itself, not this classification.
- `ts` comes from the wall clock and can go backwards if the system clock is changed;
  `duration_us` uses the monotonic clock.
