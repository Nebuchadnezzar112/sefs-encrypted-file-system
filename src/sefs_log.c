/*
 * sefs_log.c - metadata-only event logging for Part B. See sefs_log.h.
 *
 * Privacy: names are replaced by pseudo = first 16 hex chars of HMAC-SHA256(k, name), where
 * k = HMAC-SHA256(master key, "sefs-log-pseudonym-v1"). Without the master key nobody can test a
 * guessed name against the log. Nothing derived from file content is ever written.
 *
 * Robustness: every error is swallowed and errno is restored, so the SEFS function that called us
 * behaves exactly as it would without logging.
 */
#define _XOPEN_SOURCE 700

#include "sefs_log.h"
#include "sefs_format.h"
#include "sefs_fs.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#define PSEUDO_HEX      16                       /* characters of the pseudonym kept */
#define NAME_CAP        4096                     /* longest name we pseudonymise */
#define PSEUDO_LABEL    "sefs-log-pseudonym-v1"  /* domain separation for the derived key */

static const char *const op_names[] = {
    "create", "delete", "encrypt", "decrypt", "read", "write", "size", "check", "health"
};
static const char *const result_names[] = {
    "ok", "auth_fail", "not_owner", "not_found", "integrity_fail", "invalid", "error"
};

int sefs_log_enabled(void)
{
    const char *path = getenv(SEFS_LOG_ENV);
    return path != NULL && path[0] != '\0';
}

void sefs_log_now(struct timespec *t)
{
    if (clock_gettime(CLOCK_MONOTONIC, t) != 0) {
        t->tv_sec = 0;
        t->tv_nsec = 0;
    }
}

/* Reads <store>/master.key and returns only the 16-byte master key. Returns 1 or -1. */
static int load_master_key(unsigned char key[SEFS_KEY_LEN])
{
    unsigned char raw[SEFS_MASTER_LEN], iv[SEFS_IV_LEN];
    const char *dir = sefs_store_dir();
    size_t cap = strlen(dir) + sizeof "/" SEFS_MASTER_NAME, got = 0;
    char *path = malloc(cap);
    struct stat st;
    int fd, rc = -1;

    if (path == NULL)
        return -1;
    snprintf(path, cap, "%s/%s", dir, SEFS_MASTER_NAME);
    fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    free(path);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == SEFS_MASTER_LEN) {
        while (got < sizeof raw) {
            ssize_t n = read(fd, raw + got, sizeof raw - got);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            got += (size_t)n;
        }
        if (got == sizeof raw && sefs_master_decode(raw, sizeof raw, key, iv) == 1)
            rc = 1;
    }
    close(fd);
    OPENSSL_cleanse(raw, sizeof raw);
    OPENSSL_cleanse(iv, sizeof iv);
    return rc;
}

int sefs_log_pseudonym(const char *name, char out[PSEUDO_HEX + 1])
{
    unsigned char master[SEFS_KEY_LEN], k[SEFS_DIGEST_LEN], mac[SEFS_DIGEST_LEN];
    char hex[SEFS_DIGEST_LEN * 2 + 1];
    unsigned int n1 = 0, n2 = 0;
    int rc = -1;

    snprintf(out, PSEUDO_HEX + 1, "-");
    if (name == NULL || load_master_key(master) != 1)
        return -1;
    if (HMAC(EVP_sha256(), master, SEFS_KEY_LEN, (const unsigned char *)PSEUDO_LABEL,
             strlen(PSEUDO_LABEL), k, &n1) != NULL && n1 == SEFS_DIGEST_LEN &&
        HMAC(EVP_sha256(), k, sizeof k, (const unsigned char *)name, strnlen(name, NAME_CAP),
             mac, &n2) != NULL && n2 == SEFS_DIGEST_LEN &&
        sefs_hex_encode(mac, sizeof mac, hex, sizeof hex) == 1) {
        memcpy(out, hex, PSEUDO_HEX);
        out[PSEUDO_HEX] = '\0';
        rc = 1;
    }
    OPENSSL_cleanse(master, sizeof master);
    OPENSSL_cleanse(k, sizeof k);
    return rc;
}

/* The timestamp field: SEFS_SIM_TIME if it is a valid non-negative number, else the real clock. */
static void format_ts(char *out, size_t cap)
{
    const char *sim = getenv(SEFS_SIM_TIME_ENV);
    struct timespec now;

    if (sim != NULL && sim[0] != '\0') {
        char *end = NULL;
        double v;
        errno = 0;
        v = strtod(sim, &end);
        if (errno == 0 && end != sim && *end == '\0' && isfinite(v) && v >= 0.0 && v < 1e15) {
            snprintf(out, cap, "%.3f", v);
            return;
        }
    }
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        now.tv_sec = 0;
        now.tv_nsec = 0;
    }
    snprintf(out, cap, "%lld.%03ld", (long long)now.tv_sec, now.tv_nsec / 1000000L);
}

/* Writes a number, or nothing for "not applicable". */
static void format_opt(char *out, size_t cap, long v)
{
    if (v < 0)
        out[0] = '\0';
    else
        snprintf(out, cap, "%ld", v);
}

/* Writes all of buf with a single write() call. Returns 1 if every byte went out. */
static int write_once(int fd, const char *buf, size_t len)
{
    ssize_t n;
    do {
        n = write(fd, buf, len);
    } while (n < 0 && errno == EINTR);
    return n == (ssize_t)len ? 1 : -1;
}

void sefs_log_event(int op, const char *user, const char *file, long position, long length,
                    size_t bytes, int result, const struct timespec *start)
{
    const int saved_errno = errno;
    const char *path = getenv(SEFS_LOG_ENV);
    char ts[40], up[PSEUDO_HEX + 1], fp[PSEUDO_HEX + 1], pos[24], len[24];
    char line[sizeof SEFS_LOG_HEADER + 256];
    struct timespec end;
    long long dur = 0;
    int fd, n, header;
    size_t off;

    if (path == NULL || path[0] == '\0' || op < SEFS_OP_CREATE || op > SEFS_OP_HEALTH ||
        result < SEFS_R_OK || result > SEFS_R_ERROR)
        goto out;

    sefs_log_now(&end);
    if (start != NULL) {
        dur = (long long)(end.tv_sec - start->tv_sec) * 1000000LL +
              (end.tv_nsec - start->tv_nsec) / 1000L;
        if (dur < 0)
            dur = 0;
    }
    format_ts(ts, sizeof ts);
    (void)sefs_log_pseudonym(user, up);
    (void)sefs_log_pseudonym(file, fp);
    format_opt(pos, sizeof pos, position);
    format_opt(len, sizeof len, length);

    /* Create the file with the header, or append to the existing one. */
    header = 1;
    fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
        if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
            close(fd);
            goto out;
        }
    } else if (errno == EEXIST) {
        struct stat st;
        header = 0;
        fd = open(path, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0)
            goto out;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            goto out;
        }
    } else {
        goto out;
    }

    off = 0;
    if (header) {
        memcpy(line, SEFS_LOG_HEADER "\n", sizeof SEFS_LOG_HEADER);
        off = sizeof SEFS_LOG_HEADER;            /* header + '\n', without the NUL */
    }
    n = snprintf(line + off, sizeof line - off, "%s,%s,%s,%s,%s,%s,%zu,%s,%lld\n",
                 ts, up, op_names[op], fp, pos, len, bytes, result_names[result], dur);
    if (n > 0 && (size_t)n < sizeof line - off)
        (void)write_once(fd, line, off + (size_t)n);   /* one write(): lines never interleave */
    (void)close(fd);
out:
    errno = saved_errno;
}
