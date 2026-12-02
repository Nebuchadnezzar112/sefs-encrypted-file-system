/*
 * sefs_auth.c - SEFS Part 1: user authentication.
 *
 * Specification (lecturer's brief, unchanged):
 *   username : [a-zA-Z0-9], length 6..31
 *   password : [a-zA-Z0-9@#$%&*()-+=], length 9..31
 *   salt     : 32 random bytes per password (RAND_bytes)
 *   hash     : PKCS5_PBKDF2_HMAC_SHA1, 20000 iterations
 *   passwd   : one line per user  "username:saltHex:hashHex"
 *
 * Safe-coding practices taken from the literature review (none change the file format):
 *   - Use OpenSSL only, never home-made crypto (lesson of the EncFS/eCryptfs audits).
 *   - Compare hashes in constant time with CRYPTO_memcmp (no timing leak).
 *   - Wipe passwords-derived secrets from memory with OPENSSL_cleanse.
 *   - Rewrite the passwd file atomically: write a temp file, then rename() over the
 *     original (the approach gocryptfs uses for password changes), so a crash never
 *     leaves a half-written passwd file.
 *   - Create passwd with permissions 0600 (owner read/write only).
 */
#define _POSIX_C_SOURCE 200809L

#include "sefs_auth.h"
#include "sefs_format.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* ------------------------------------------------------------------ validation */

static int all_chars_in(const char *s, const char *extra)
{
    for (; *s; s++) {
        char c = *s;
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!ok && (extra == NULL || strchr(extra, c) == NULL))
            return 0;
    }
    return 1;
}

int sefs_username_ok(const char *u)
{
    size_t n;
    if (u == NULL) return 0;
    n = strlen(u);
    return n >= SEFS_USER_MIN && n <= SEFS_USER_MAX && all_chars_in(u, NULL);
}

int sefs_password_ok(const char *p)
{
    size_t n;
    if (p == NULL) return 0;
    n = strlen(p);
    return n >= SEFS_PASS_MIN && n <= SEFS_PASS_MAX && all_chars_in(p, "@#$%&*()-+=");
}

/* ------------------------------------------------------------------ crypto */

int sefs_pbkdf2_sha1(const char *p, size_t plen,
                     const unsigned char *salt, size_t saltlen,
                     int iterations, unsigned char *out, size_t outlen)
{
    if (p == NULL || salt == NULL || out == NULL || iterations < 1)
        return SEFS_ERROR;
    if (PKCS5_PBKDF2_HMAC_SHA1(p, (int)plen, salt, (int)saltlen,
                               iterations, (int)outlen, out) != 1)
        return SEFS_ERROR;
    return SEFS_OKAY;
}

static int hash_password(const char *p, const unsigned char salt[SEFS_SALT_LEN],
                         unsigned char hash[SEFS_HASH_LEN])
{
    return sefs_pbkdf2_sha1(p, strlen(p), salt, SEFS_SALT_LEN,
                            SEFS_PBKDF2_ITER, hash, SEFS_HASH_LEN);
}

/* ------------------------------------------------------------------ passwd file access */

/*
 * Looks up u in pFile.
 * Returns 1 if found (salt/hash filled), 0 if not found or file missing, -1 on read error.
 * Malformed lines are skipped (never trusted).
 */
static int find_user(const char *u, const char *pFile,
                     unsigned char salt[SEFS_SALT_LEN], unsigned char hash[SEFS_HASH_LEN])
{
    FILE *fp;
    char *line = NULL;
    size_t cap = 0;
    char name[SEFS_USER_MAX + 1];
    int found = 0;

    fp = fopen(pFile, "r");
    if (fp == NULL)
        return (errno == ENOENT) ? 0 : -1;

    while (getline(&line, &cap, fp) != -1) {
        if (sefs_passwd_parse_line(line, name, salt, hash) == 1 && strcmp(name, u) == 0) {
            found = 1;
            break;
        }
    }
    if (!found && ferror(fp))
        found = -1;

    free(line);
    fclose(fp);
    if (found != 1) {
        OPENSSL_cleanse(salt, SEFS_SALT_LEN);
        OPENSSL_cleanse(hash, SEFS_HASH_LEN);
    }
    return found;
}

/*
 * Atomically rewrites pFile, copying every line except those belonging to user u.
 * If new_line is not NULL it is written in place of u's (first) entry.
 * Lines that do not belong to u are copied unchanged, even if malformed.
 */
static int rewrite_without_user(const char *u, const char *pFile, const char *new_line)
{
    FILE *in = NULL, *out = NULL;
    char *line = NULL;
    size_t cap = 0;
    char *tmp_path = NULL;
    char name[SEFS_USER_MAX + 1];
    unsigned char salt[SEFS_SALT_LEN], hash[SEFS_HASH_LEN];
    int fd = -1, replaced = 0, rc = SEFS_ERROR;
    size_t tlen;

    in = fopen(pFile, "r");
    if (in == NULL)
        return SEFS_ERROR;

    tlen = strlen(pFile) + sizeof(".tmpXXXXXX");
    tmp_path = malloc(tlen);
    if (tmp_path == NULL)
        goto done;
    snprintf(tmp_path, tlen, "%s.tmpXXXXXX", pFile);

    fd = mkstemp(tmp_path);                 /* same directory => rename() is atomic */
    if (fd < 0)
        goto done;
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0)
        goto done;
    out = fdopen(fd, "w");
    if (out == NULL)
        goto done;
    fd = -1;                                /* now owned by out */

    while (getline(&line, &cap, in) != -1) {
        int is_target = (sefs_passwd_parse_line(line, name, salt, hash) == 1 &&
                         strcmp(name, u) == 0);
        if (is_target) {
            if (new_line != NULL && !replaced) {
                if (fputs(new_line, out) == EOF) goto done;
                replaced = 1;
            }
            continue;                       /* drop the old entry */
        }
        if (fputs(line, out) == EOF) goto done;
        if (line[strlen(line) - 1] != '\n' && fputc('\n', out) == EOF) goto done;
    }
    if (ferror(in))
        goto done;

    if (fflush(out) != 0 || fsync(fileno(out)) != 0)
        goto done;
    if (fclose(out) != 0) { out = NULL; goto done; }
    out = NULL;

    if (rename(tmp_path, pFile) != 0)
        goto done;
    free(tmp_path);
    tmp_path = NULL;                        /* renamed: nothing to unlink */
    rc = SEFS_OKAY;

done:
    OPENSSL_cleanse(salt, sizeof salt);
    OPENSSL_cleanse(hash, sizeof hash);
    free(line);
    if (in) fclose(in);
    if (out) fclose(out);
    if (fd >= 0) close(fd);
    if (tmp_path) { unlink(tmp_path); free(tmp_path); }
    return rc;
}

/* Appends one line, making sure the previous last line ended with '\n'. */
static int append_line(const char *pFile, const char *line)
{
    int fd, rc = SEFS_ERROR;
    struct stat st;
    size_t len = strlen(line);

    fd = open(pFile, O_RDWR | O_CREAT | O_APPEND, S_IRUSR | S_IWUSR);
    if (fd < 0)
        return SEFS_ERROR;

    if (fstat(fd, &st) == 0 && st.st_size > 0) {
        char last;
        if (pread(fd, &last, 1, st.st_size - 1) == 1 && last != '\n') {
            if (write(fd, "\n", 1) != 1)
                goto done;
        }
    }
    if (write(fd, line, len) != (ssize_t)len)
        goto done;
    if (fsync(fd) != 0)
        goto done;
    rc = SEFS_OKAY;
done:
    close(fd);
    return rc;
}

/* ------------------------------------------------------------------ public API */

int register_user(const char *u, const char *p, const char *pFile)
{
    unsigned char salt[SEFS_SALT_LEN], hash[SEFS_HASH_LEN];
    unsigned char old_salt[SEFS_SALT_LEN], old_hash[SEFS_HASH_LEN];
    char line[SEFS_PASSWD_LINE_MAX + 1];
    int rc = SEFS_ERROR, found;

    if (pFile == NULL || !sefs_username_ok(u) || !sefs_password_ok(p))
        return SEFS_ERROR;

    found = find_user(u, pFile, old_salt, old_hash);
    OPENSSL_cleanse(old_salt, sizeof old_salt);
    OPENSSL_cleanse(old_hash, sizeof old_hash);
    if (found != 0)                         /* duplicate user (1) or read error (-1) */
        return SEFS_ERROR;

    if (RAND_bytes(salt, SEFS_SALT_LEN) != 1)
        goto done;
    if (hash_password(p, salt, hash) != SEFS_OKAY)
        goto done;
    if (sefs_passwd_format_line(u, salt, hash, line, sizeof line) != 1)
        goto done;
    rc = append_line(pFile, line);

done:
    OPENSSL_cleanse(salt, sizeof salt);
    OPENSSL_cleanse(hash, sizeof hash);
    OPENSSL_cleanse(line, sizeof line);
    return rc;
}

int is_user_valid(const char *u, const char *pFile)
{
    unsigned char salt[SEFS_SALT_LEN], hash[SEFS_HASH_LEN];
    int found;

    if (pFile == NULL || !sefs_username_ok(u))
        return SEFS_ERROR;
    found = find_user(u, pFile, salt, hash);
    OPENSSL_cleanse(salt, sizeof salt);
    OPENSSL_cleanse(hash, sizeof hash);
    return (found == 1) ? SEFS_OKAY : SEFS_ERROR;
}

int match_user(const char *u, const char *p, const char *pFile)
{
    unsigned char salt[SEFS_SALT_LEN], stored[SEFS_HASH_LEN], computed[SEFS_HASH_LEN];
    int rc = SEFS_ERROR;

    if (pFile == NULL || !sefs_username_ok(u) || !sefs_password_ok(p))
        return SEFS_ERROR;
    if (find_user(u, pFile, salt, stored) != 1)
        return SEFS_ERROR;

    if (hash_password(p, salt, computed) == SEFS_OKAY &&
        CRYPTO_memcmp(computed, stored, SEFS_HASH_LEN) == 0)   /* constant time */
        rc = SEFS_OKAY;

    OPENSSL_cleanse(salt, sizeof salt);
    OPENSSL_cleanse(stored, sizeof stored);
    OPENSSL_cleanse(computed, sizeof computed);
    return rc;
}

int delete_user(const char *u, const char *p, const char *pFile)
{
    if (match_user(u, p, pFile) != SEFS_OKAY)
        return SEFS_ERROR;
    return rewrite_without_user(u, pFile, NULL);
}

int change_user_password(const char *u, const char *p, const char *pn, const char *pFile)
{
    unsigned char salt[SEFS_SALT_LEN], hash[SEFS_HASH_LEN];
    char line[SEFS_PASSWD_LINE_MAX + 1];
    int rc = SEFS_ERROR;

    if (!sefs_password_ok(pn))
        return SEFS_ERROR;
    if (match_user(u, p, pFile) != SEFS_OKAY)
        return SEFS_ERROR;

    if (RAND_bytes(salt, SEFS_SALT_LEN) != 1)          /* fresh salt for the new password */
        goto done;
    if (hash_password(pn, salt, hash) != SEFS_OKAY)
        goto done;
    if (sefs_passwd_format_line(u, salt, hash, line, sizeof line) != 1)
        goto done;
    rc = rewrite_without_user(u, pFile, line);

done:
    OPENSSL_cleanse(salt, sizeof salt);
    OPENSSL_cleanse(hash, sizeof hash);
    OPENSSL_cleanse(line, sizeof line);
    return rc;
}
