/*
 * sefs_format.h - ALL byte-level / on-disk format code for SEFS lives here.
 *
 * Every decision marked PROVISIONAL is waiting for the lecturer's answer to the
 * "Lecturer clarifications" checklist. If the lecturer answers differently,
 * only this module (and its .c file) needs to change.
 */
#ifndef SEFS_FORMAT_H
#define SEFS_FORMAT_H

#include <stddef.h>

/* Fixed by the brief */
#define SEFS_SALT_LEN        32      /* bytes of random salt per password        */
#define SEFS_PBKDF2_ITER     20000   /* PKCS5_PBKDF2_HMAC_SHA1 iteration count    */

/* PROVISIONAL: derived hash length = SHA-1 output size (20 bytes = 40 hex chars) */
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
 * PROVISIONAL: we WRITE lowercase hex; we ACCEPT upper- or lowercase on read
 * (tolerant reading helps interoperability with groups that chose uppercase).
 * out must hold 2*len + 1 bytes. Returns 1 on success, -1 on error.
 */
int sefs_hex_encode(const unsigned char *in, size_t len, char *out, size_t out_size);

/* Decodes exactly expected_len bytes from a hex string of exactly 2*expected_len chars. */
int sefs_hex_decode(const char *hex, unsigned char *out, size_t expected_len);

/*
 * passwd line:  username:saltHex:hashHex
 * PROVISIONAL: lines end with LF ('\n'); a trailing CR is tolerated on read.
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

#endif /* SEFS_FORMAT_H */
