/*
 * sefs_fs.h - SEFS Parts 2 and 3: encrypted file system.
 *
 * A file of S bytes is stored as ceil(S / 1024) encrypted chunks that form a chain. A file of
 * up to 1024 bytes has one chunk, which is exactly the simplified SEFS of Part 2.
 *
 * All data lives in the store directory: environment variable SEFS_STORE, default "store".
 * It holds passwd, master.key, sefs.list, <filename>.meta and the chunk files.
 *
 * Every function except system_health_check() validates its inputs, authenticates the
 * caller against <store>/passwd, and checks that the caller owns the file.
 * Return values: 1 = OKAY, -1 = ERROR (char* functions return NULL on error).
 */
#ifndef SEFS_FS_H
#define SEFS_FS_H

#include <stddef.h>

/* Safety cap on the size of one file: 16 MiB = 16384 chunks. */
#define SEFS_MAX_FILE_SIZE ((size_t)16 * 1024 * 1024)

/* Create an empty file owned by u. Fails if the name is already used. */
int create_file(const char *u, const char *p, const char *filename);

/* Remove the file: list entry, meta file and every chunk. */
int delete_file(const char *u, const char *p, const char *filename);

/*
 * Read the plaintext file `filename` from the current directory and store it encrypted
 * under the same name. If u already owns that name its content is replaced.
 */
int encrypt_file(const char *u, const char *p, const char *filename);

/* Write the decrypted content to the path pfilename (which must be outside the store). */
int decrypt_file(const char *u, const char *p, const char *filename, const char *pfilename);

/*
 * Return up to len bytes starting at position as a NUL-terminated string (caller frees).
 * len is shortened at the end of the file; position > file size returns NULL.
 */
char *read_from_file(const char *u, const char *p, const char *filename, int position, int len);

/*
 * Insert newcontent at position; position == file size appends, beyond that is an error.
 * Chunks that lie completely before position are not rewritten (except a full last chunk
 * when appending: its "next" must point to the new chunk).
 */
int write_to_file(const char *u, const char *p, const char *filename, int position,
                  const char *newcontent);

/* File size in bytes, or -1. */
int file_size(const char *u, const char *p, const char *filename);

/*
 * 1 if the meta digest matches sefs.list, every chunk exists with a correct HMAC, the chain
 * follows the meta order, and the chunk sizes add up to the file size. Otherwise -1.
 */
int file_integrity_check(const char *u, const char *p, const char *filename);

/* 1 only if every file in sefs.list passes the integrity check. No login needed. */
int system_health_check(void);

/* The store directory in use (never NULL). */
const char *sefs_store_dir(void);

#endif /* SEFS_FS_H */
