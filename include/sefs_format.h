/*
 * sefs_format.h - ALL byte-level / on-disk format code for SEFS lives here.
 *
 * Every choice marked DESIGN DECISION (brief silent) is ours, where the lecturer's brief says
 * nothing; each carries a one-line justification. All of them are listed in docs/FORMAT.md.
 * Only this module (and its .c file) holds byte layouts.
 */
#ifndef SEFS_FORMAT_H
#define SEFS_FORMAT_H

#include <stddef.h>
#include <stdint.h>

/* Fixed by the brief */
#define SEFS_SALT_LEN        32      /* bytes of random salt per password        */
#define SEFS_PBKDF2_ITER     20000   /* PKCS5_PBKDF2_HMAC_SHA1 iteration count    */

/* DESIGN DECISION (brief silent): derived hash length = 20 bytes = 40 hex chars, the natural
 * output size of PBKDF2-HMAC-SHA1 named in the brief */
#define SEFS_HASH_LEN        20

#define SEFS_SALT_HEX_LEN    (SEFS_SALT_LEN * 2)
#define SEFS_HASH_HEX_LEN    (SEFS_HASH_LEN * 2)

#define SEFS_USER_MIN        6
#define SEFS_USER_MAX        31
#define SEFS_PASS_MIN        9
#define SEFS_PASS_MAX        31

/* Longest valid passwd line: user ':' salt ':' hash '\n' '\0' */
#define SEFS_PASSWD_LINE_MAX (SEFS_USER_MAX + 1 + SEFS_SALT_HEX_LEN + 1 + SEFS_HASH_HEX_LEN + 2)

/*
 * Hex encoding.
 * DESIGN DECISION (brief silent): we WRITE lowercase hex (matches OpenSSL's hex output); we ACCEPT
 * upper- or lowercase on read (tolerant reading helps interoperability with other groups).
 * out must hold 2*len + 1 bytes. Returns 1 on success, -1 on error.
 */
int sefs_hex_encode(const unsigned char *in, size_t len, char *out, size_t out_size);

/* Decodes exactly expected_len bytes from a hex string of exactly 2*expected_len chars. */
int sefs_hex_decode(const char *hex, unsigned char *out, size_t expected_len);

/*
 * passwd line:  username:saltHex:hashHex
 * DESIGN DECISION (brief silent): lines end with LF ('\n'), the Linux norm; a trailing CR is
 * tolerated on read for interoperability.
 */
int sefs_passwd_format_line(const char *username,
                            const unsigned char salt[SEFS_SALT_LEN],
                            const unsigned char hash[SEFS_HASH_LEN],
                            char *out, size_t out_size);

/* Parses one line. user_out must hold SEFS_USER_MAX + 1 bytes. Returns 1 or -1. */
int sefs_passwd_parse_line(const char *line,
                           char *user_out,
                           unsigned char salt_out[SEFS_SALT_LEN],
                           unsigned char hash_out[SEFS_HASH_LEN]);

/* ================================================================== Part 2 / 3 */

/* Names inside the store directory */
#define SEFS_PASSWD_NAME     "passwd"
#define SEFS_MASTER_NAME     "master.key"
#define SEFS_LIST_NAME       "sefs.list"     // DESIGN DECISION (brief silent): list name
#define SEFS_META_SUFFIX     ".meta"

/* Fixed by the brief */
#define SEFS_KEY_LEN         16              /* AES-128 key                         */
#define SEFS_IV_LEN          16              /* AES block size                      */
#define SEFS_DIGEST_LEN      32              /* SHA-256 and HMAC-SHA256 output      */
#define SEFS_CHUNK_SIZE      1024            /* plaintext bytes per chunk           */
#define SEFS_CHUNK_NAME_MAX  20
#define SEFS_FILENAME_MAX    64
#define SEFS_NO_CHUNK        "NULL"          /* "no chunk" marker                   */

// DESIGN DECISION (brief silent): master key file = 16-byte key then 16-byte IV, raw - the brief
// says binary 128-bit key and IV; this is the simplest layout
#define SEFS_MASTER_LEN      (SEFS_KEY_LEN + SEFS_IV_LEN)

// DESIGN DECISION (brief silent): chunk file = IV | next name (21, NUL-padded) | size (u32 BE) |
// ciphertext - holds every field the brief lists, in the brief's order
#define SEFS_NEXT_LEN        (SEFS_CHUNK_NAME_MAX + 1)
#define SEFS_CHUNK_HDR_LEN   (SEFS_IV_LEN + SEFS_NEXT_LEN + 4)
#define SEFS_CHUNK_FILE_LEN  (SEFS_CHUNK_HDR_LEN + SEFS_CHUNK_SIZE)

/* filename ':' 64 hex '\n' '\0' */
#define SEFS_LIST_LINE_MAX   (SEFS_FILENAME_MAX + 1 + SEFS_DIGEST_LEN * 2 + 2)

/* 1 if valid, 0 if not. Filename: [a-zA-Z0-9._-]{1,64}, not "." or "..". */
int sefs_filename_ok(const char *name);
/* Chunk name: 1-20 alphanumeric characters, and not the reserved word "NULL". */
int sefs_chunk_name_ok(const char *name);

/* ---- master key file ---- */
int sefs_master_encode(const unsigned char key[SEFS_KEY_LEN], const unsigned char iv[SEFS_IV_LEN],
                       unsigned char out[SEFS_MASTER_LEN]);
int sefs_master_decode(const unsigned char *in, size_t len,
                       unsigned char key[SEFS_KEY_LEN], unsigned char iv[SEFS_IV_LEN]);

/* ---- chunk file ---- */
typedef struct {
    unsigned char iv[SEFS_IV_LEN];
    char          next[SEFS_NEXT_LEN];           /* next chunk name or "NULL" */
    uint32_t      size;                          /* real content bytes, 0..1024 */
    unsigned char ciphertext[SEFS_CHUNK_SIZE];
} sefs_chunk;

int sefs_chunk_encode(const sefs_chunk *c, unsigned char out[SEFS_CHUNK_FILE_LEN]);
int sefs_chunk_decode(const unsigned char *in, size_t len, sefs_chunk *c);

/* ---- meta file (the plaintext, before encryption with the master key) ---- */
typedef struct {
    char          name[SEFS_CHUNK_NAME_MAX + 1];
    unsigned char key[SEFS_KEY_LEN];
    unsigned char hmac[SEFS_DIGEST_LEN];
} sefs_chunk_entry;

typedef struct {
    char              owner[SEFS_USER_MAX + 1];
    uint32_t          nchunks;
    uint64_t          size;                      /* file size in bytes */
    char              start[SEFS_CHUNK_NAME_MAX + 1];
    char              end[SEFS_CHUNK_NAME_MAX + 1];
    sefs_chunk_entry *chunks;                    /* malloc'd array of nchunks, or NULL */
} sefs_meta;

/* On success *out is malloc'd (caller wipes and frees it) and *out_len is its length. */
int  sefs_meta_encode(const sefs_meta *m, unsigned char **out, size_t *out_len);
/* On success the caller must call sefs_meta_free(m). On error nothing is left allocated. */
int  sefs_meta_decode(const unsigned char *in, size_t len, sefs_meta *m);
/* Wipes the chunk keys, frees the array and zeroes the struct. */
void sefs_meta_free(sefs_meta *m);

/* ---- master file list line:  filename:sha256hex ---- */
int sefs_list_format_line(const char *filename, const unsigned char digest[SEFS_DIGEST_LEN],
                          char *out, size_t out_size);
/* filename_out must hold SEFS_FILENAME_MAX + 1 bytes. */
int sefs_list_parse_line(const char *line, char *filename_out,
                         unsigned char digest_out[SEFS_DIGEST_LEN]);

#endif /* SEFS_FORMAT_H */
