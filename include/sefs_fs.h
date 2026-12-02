/*
 * sefs_fs.h - SEFS Part 2: simplified encrypted file system (one chunk per file).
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

/* Simplified SEFS limit: one chunk of content per file. Part 3 replaces this. */
#define SEFS_SIMPLE_MAX_FILE_SIZE 1024

/* Create an empty file owned by u. Fails if the name is already used. */
int create_file(const char *u, const char *p, const char *filename);

/* Remove the file: list entry, meta file and chunk. */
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

/* Insert newcontent at position; position == file size appends, beyond that is an error. */
int write_to_file(const char *u, const char *p, const char *filename, int position,
                  const char *newcontent);

/* File size in bytes, or -1. */
int file_size(const char *u, const char *p, const char *filename);

/* 1 if the meta digest matches sefs.list and the chunk HMAC is correct, otherwise -1. */
int file_integrity_check(const char *u, const char *p, const char *filename);

/* 1 only if every file in sefs.list passes the integrity check. No login needed. */
int system_health_check(void);

/* The store directory in use (never NULL). */
const char *sefs_store_dir(void);

#endif /* SEFS_FS_H */
