/*
 * sefs_format.c - on-disk format helpers (hex encoding, passwd lines).
 * See sefs_format.h for the DESIGN DECISIONS (brief silent) and their justification.
 */
#include "sefs_format.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;   /* DESIGN DECISION (brief silent): accept uppercase, tolerant reading helps interoperability */
    return -1;
}

int sefs_hex_encode(const unsigned char *in, size_t len, char *out, size_t out_size)
{
    static const char digits[] = "0123456789abcdef";   /* DESIGN DECISION (brief silent): lowercase, matches OpenSSL's hex output */
    size_t i;

    if (in == NULL || out == NULL || out_size < 2 * len + 1)
        return -1;
    for (i = 0; i < len; i++) {
        out[2 * i]     = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 0x0F];
    }
    out[2 * len] = '\0';
    return 1;
}

int sefs_hex_decode(const char *hex, unsigned char *out, size_t expected_len)
{
    size_t i;

    if (hex == NULL || out == NULL || strlen(hex) != 2 * expected_len)
        return -1;
    for (i = 0; i < expected_len; i++) {
        int hi = hex_value(hex[2 * i]);
        int lo = hex_value(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 1;
}

int sefs_passwd_format_line(const char *username,
                            const unsigned char salt[SEFS_SALT_LEN],
                            const unsigned char hash[SEFS_HASH_LEN],
                            char *out, size_t out_size)
{
    char salt_hex[SEFS_SALT_HEX_LEN + 1];
    char hash_hex[SEFS_HASH_HEX_LEN + 1];
    int n;

    if (username == NULL || salt == NULL || hash == NULL || out == NULL)
        return -1;
    if (sefs_hex_encode(salt, SEFS_SALT_LEN, salt_hex, sizeof salt_hex) != 1 ||
        sefs_hex_encode(hash, SEFS_HASH_LEN, hash_hex, sizeof hash_hex) != 1)
        return -1;

    /* ':' separator from the brief; DESIGN DECISION (brief silent): LF line ending, the Linux norm */
    n = snprintf(out, out_size, "%s:%s:%s\n", username, salt_hex, hash_hex);
    if (n < 0 || (size_t)n >= out_size)
        return -1;
    return 1;
}

int sefs_passwd_parse_line(const char *line,
                           char *user_out,
                           unsigned char salt_out[SEFS_SALT_LEN],
                           unsigned char hash_out[SEFS_HASH_LEN])
{
    char buf[SEFS_PASSWD_LINE_MAX + 1];
    char *c1, *c2;
    size_t len;

    if (line == NULL || user_out == NULL || salt_out == NULL || hash_out == NULL)
        return -1;

    len = strlen(line);
    if (len == 0 || len > SEFS_PASSWD_LINE_MAX)
        return -1;
    memcpy(buf, line, len + 1);

    /* strip LF and a tolerated CR */
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
        buf[--len] = '\0';

    c1 = strchr(buf, ':');
    if (c1 == NULL) return -1;
    c2 = strchr(c1 + 1, ':');
    if (c2 == NULL || strchr(c2 + 1, ':') != NULL) return -1;
    *c1 = '\0';
    *c2 = '\0';

    if (strlen(buf) < SEFS_USER_MIN || strlen(buf) > SEFS_USER_MAX)
        return -1;
    if (sefs_hex_decode(c1 + 1, salt_out, SEFS_SALT_LEN) != 1 ||
        sefs_hex_decode(c2 + 1, hash_out, SEFS_HASH_LEN) != 1)
        return -1;

    memcpy(user_out, buf, strlen(buf) + 1);
    return 1;
}

/* ================================================================== Part 2 / 3 */

static int is_alnum_ascii(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

int sefs_filename_ok(const char *name)
{
    size_t i;

    if (name == NULL || name[0] == '\0' || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return 0;
    for (i = 0; name[i] != '\0'; i++) {
        char c = name[i];
        if (i >= SEFS_FILENAME_MAX)
            return 0;
        if (!is_alnum_ascii(c) && c != '.' && c != '_' && c != '-')
            return 0;
    }
    return 1;
}

int sefs_chunk_name_ok(const char *name)
{
    size_t i;

    if (name == NULL || name[0] == '\0' || strcmp(name, SEFS_NO_CHUNK) == 0)
        return 0;
    for (i = 0; name[i] != '\0'; i++)
        if (i >= SEFS_CHUNK_NAME_MAX || !is_alnum_ascii(name[i]))
            return 0;
    return 1;
}

/* ------------------------------------------------------------------ master key file */

// DESIGN DECISION (brief silent): 32 raw bytes, key first then IV - the brief says binary 128-bit
// key and IV; this is the simplest layout
int sefs_master_encode(const unsigned char key[SEFS_KEY_LEN], const unsigned char iv[SEFS_IV_LEN],
                       unsigned char out[SEFS_MASTER_LEN])
{
    if (key == NULL || iv == NULL || out == NULL)
        return -1;
    memcpy(out, key, SEFS_KEY_LEN);
    memcpy(out + SEFS_KEY_LEN, iv, SEFS_IV_LEN);
    return 1;
}

int sefs_master_decode(const unsigned char *in, size_t len,
                       unsigned char key[SEFS_KEY_LEN], unsigned char iv[SEFS_IV_LEN])
{
    if (in == NULL || key == NULL || iv == NULL || len != SEFS_MASTER_LEN)
        return -1;
    memcpy(key, in, SEFS_KEY_LEN);
    memcpy(iv, in + SEFS_KEY_LEN, SEFS_IV_LEN);
    return 1;
}

/* ------------------------------------------------------------------ chunk file */

// DESIGN DECISION (brief silent): IV(16) | next(21, NUL-padded) | size(u32 big-endian) | ciphertext(1024)
// - holds every field the brief lists, in the brief's order
int sefs_chunk_encode(const sefs_chunk *c, unsigned char out[SEFS_CHUNK_FILE_LEN])
{
    unsigned char *p = out;

    if (c == NULL || out == NULL || c->size > SEFS_CHUNK_SIZE)
        return -1;
    if (strcmp(c->next, SEFS_NO_CHUNK) != 0 && !sefs_chunk_name_ok(c->next))
        return -1;

    memcpy(p, c->iv, SEFS_IV_LEN);
    p += SEFS_IV_LEN;
    memset(p, 0, SEFS_NEXT_LEN);
    memcpy(p, c->next, strlen(c->next));
    p += SEFS_NEXT_LEN;
    p[0] = (unsigned char)(c->size >> 24);
    p[1] = (unsigned char)(c->size >> 16);
    p[2] = (unsigned char)(c->size >> 8);
    p[3] = (unsigned char)(c->size);
    p += 4;
    memcpy(p, c->ciphertext, SEFS_CHUNK_SIZE);
    return 1;
}

int sefs_chunk_decode(const unsigned char *in, size_t len, sefs_chunk *c)
{
    const unsigned char *p = in;

    if (in == NULL || c == NULL || len != SEFS_CHUNK_FILE_LEN)
        return -1;
    memcpy(c->iv, p, SEFS_IV_LEN);
    p += SEFS_IV_LEN;
    if (p[SEFS_NEXT_LEN - 1] != 0)               /* must be NUL-terminated */
        return -1;
    memcpy(c->next, p, SEFS_NEXT_LEN);
    if (strcmp(c->next, SEFS_NO_CHUNK) != 0 && !sefs_chunk_name_ok(c->next))
        return -1;
    p += SEFS_NEXT_LEN;
    c->size = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
              ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
    if (c->size > SEFS_CHUNK_SIZE)
        return -1;
    p += 4;
    memcpy(c->ciphertext, p, SEFS_CHUNK_SIZE);
    return 1;
}

/* ------------------------------------------------------------------ meta plaintext */

/* Generous upper bounds on the text size, used to allocate the output buffer. */
#define META_HEAD_MAX   256
#define META_ENTRY_MAX  256
/* Smallest possible text of one entry (key and HMAC hex alone); bounds nchunks on read. */
#define META_ENTRY_MIN  (2 * (SEFS_KEY_LEN + SEFS_DIGEST_LEN))

/* The rules every meta must satisfy, checked both when writing and when reading. */
static int meta_consistent(const sefs_meta *m)
{
    uint32_t i;
    size_t n = strlen(m->owner);

    if (n < SEFS_USER_MIN || n > SEFS_USER_MAX)
        return 0;
    for (i = 0; i < n; i++)
        if (!is_alnum_ascii(m->owner[i]))
            return 0;

    if (m->nchunks == 0)                         // DESIGN DECISION (brief silent): empty file = 0 chunks, consistent with "minimum number of chunks"
        return m->size == 0 && strcmp(m->start, SEFS_NO_CHUNK) == 0 &&
               strcmp(m->end, SEFS_NO_CHUNK) == 0;

    if (m->chunks == NULL)
        return 0;
    /* minimum number of chunks for this size */
    if (m->size == 0 || (m->size - 1) / SEFS_CHUNK_SIZE + 1 != m->nchunks)
        return 0;
    for (i = 0; i < m->nchunks; i++)
        if (!sefs_chunk_name_ok(m->chunks[i].name))
            return 0;
    return strcmp(m->start, m->chunks[0].name) == 0 &&
           strcmp(m->end, m->chunks[m->nchunks - 1].name) == 0;
}

// DESIGN DECISION (brief silent): text lines "key=value" in a fixed order, binary values as lowercase
// hex - holds every field the brief lists, in the brief's order
int sefs_meta_encode(const sefs_meta *m, unsigned char **out, size_t *out_len)
{
    char *buf;
    size_t cap, used;
    uint32_t i;
    int n;
    char key_hex[SEFS_KEY_LEN * 2 + 1], mac_hex[SEFS_DIGEST_LEN * 2 + 1];

    if (m == NULL || out == NULL || out_len == NULL || !meta_consistent(m))
        return -1;

    cap = META_HEAD_MAX + (size_t)m->nchunks * META_ENTRY_MAX;
    buf = malloc(cap);
    if (buf == NULL)
        return -1;

    n = snprintf(buf, cap, "owner=%s\nchunks=%" PRIu32 "\nsize=%" PRIu64 "\nstart=%s\nend=%s\n",
                 m->owner, m->nchunks, m->size, m->start, m->end);
    if (n < 0 || (size_t)n >= cap)
        goto fail;
    used = (size_t)n;

    for (i = 0; i < m->nchunks; i++) {
        const sefs_chunk_entry *e = &m->chunks[i];
        if (sefs_hex_encode(e->key, SEFS_KEY_LEN, key_hex, sizeof key_hex) != 1 ||
            sefs_hex_encode(e->hmac, SEFS_DIGEST_LEN, mac_hex, sizeof mac_hex) != 1)
            goto fail;
        n = snprintf(buf + used, cap - used,
                     "chunk.%" PRIu32 ".name=%s\nchunk.%" PRIu32 ".key=%s\nchunk.%" PRIu32 ".hmac=%s\n",
                     i, e->name, i, key_hex, i, mac_hex);
        if (n < 0 || (size_t)n >= cap - used)
            goto fail;
        used += (size_t)n;
    }
    OPENSSL_cleanse(key_hex, sizeof key_hex);
    *out = (unsigned char *)buf;
    *out_len = used;
    return 1;

fail:
    OPENSSL_cleanse(key_hex, sizeof key_hex);
    OPENSSL_cleanse(buf, cap);
    free(buf);
    return -1;
}

/*
 * Expects the next line to be "<key>=<value>\n". Cuts the line out of the text,
 * moves *cur past it and returns the value, or NULL if the line is not as expected.
 */
static char *take_value(char **cur, const char *key)
{
    size_t klen = strlen(key);
    char *value, *nl;

    if (strncmp(*cur, key, klen) != 0 || (*cur)[klen] != '=')
        return NULL;
    value = *cur + klen + 1;
    nl = strchr(value, '\n');
    if (nl == NULL)
        return NULL;
    *nl = '\0';
    *cur = nl + 1;
    return value;
}

static int parse_u64(const char *s, uint64_t max, uint64_t *out)
{
    uint64_t v = 0;

    if (s == NULL || *s == '\0')
        return -1;
    for (; *s; s++) {
        uint64_t d;
        if (*s < '0' || *s > '9')
            return -1;
        d = (uint64_t)(*s - '0');
        if (v > (max - d) / 10)
            return -1;
        v = v * 10 + d;
    }
    *out = v;
    return 1;
}

static int copy_str(char *dst, size_t cap, const char *src)
{
    size_t n;

    if (src == NULL || (n = strlen(src)) >= cap)
        return -1;
    memcpy(dst, src, n + 1);
    return 1;
}

int sefs_meta_decode(const unsigned char *in, size_t len, sefs_meta *m)
{
    char *text, *cur;
    char label[40];
    uint64_t n;
    uint32_t i;

    if (in == NULL || m == NULL)
        return -1;
    memset(m, 0, sizeof *m);
    if (len == 0 || memchr(in, 0, len) != NULL)  /* text never contains NUL bytes */
        return -1;

    text = malloc(len + 1);
    if (text == NULL)
        return -1;
    memcpy(text, in, len);
    text[len] = '\0';
    cur = text;

    if (copy_str(m->owner, sizeof m->owner, take_value(&cur, "owner")) != 1)
        goto fail;
    /* A corrupt count must not cause a huge allocation, so bound it by the text length. */
    if (parse_u64(take_value(&cur, "chunks"), len / META_ENTRY_MIN, &n) != 1 || n > UINT32_MAX)
        goto fail;
    if (parse_u64(take_value(&cur, "size"), UINT64_MAX, &m->size) != 1 ||
        copy_str(m->start, sizeof m->start, take_value(&cur, "start")) != 1 ||
        copy_str(m->end, sizeof m->end, take_value(&cur, "end")) != 1)
        goto fail;

    if (n > 0) {
        m->chunks = calloc((size_t)n, sizeof *m->chunks);
        if (m->chunks == NULL)
            goto fail;
        m->nchunks = (uint32_t)n;
    }
    for (i = 0; i < m->nchunks; i++) {
        sefs_chunk_entry *e = &m->chunks[i];
        snprintf(label, sizeof label, "chunk.%" PRIu32 ".name", i);
        if (copy_str(e->name, sizeof e->name, take_value(&cur, label)) != 1)
            goto fail;
        snprintf(label, sizeof label, "chunk.%" PRIu32 ".key", i);
        if (sefs_hex_decode(take_value(&cur, label), e->key, SEFS_KEY_LEN) != 1)
            goto fail;
        snprintf(label, sizeof label, "chunk.%" PRIu32 ".hmac", i);
        if (sefs_hex_decode(take_value(&cur, label), e->hmac, SEFS_DIGEST_LEN) != 1)
            goto fail;
    }
    if (*cur != '\0' || !meta_consistent(m))
        goto fail;

    OPENSSL_cleanse(text, len);
    free(text);
    return 1;

fail:
    OPENSSL_cleanse(text, len);
    free(text);
    sefs_meta_free(m);
    return -1;
}

void sefs_meta_free(sefs_meta *m)
{
    if (m == NULL)
        return;
    if (m->chunks != NULL) {
        OPENSSL_cleanse(m->chunks, (size_t)m->nchunks * sizeof *m->chunks);
        free(m->chunks);
    }
    memset(m, 0, sizeof *m);
}

/* ------------------------------------------------------------------ master file list */

// DESIGN DECISION (brief silent): "filename:sha256hexOfMetaFileBytes\n" (digest of the encrypted
// bytes on disk, so the list can be checked without the master key)
int sefs_list_format_line(const char *filename, const unsigned char digest[SEFS_DIGEST_LEN],
                          char *out, size_t out_size)
{
    char hex[SEFS_DIGEST_LEN * 2 + 1];
    int n;

    if (!sefs_filename_ok(filename) || digest == NULL || out == NULL)
        return -1;
    if (sefs_hex_encode(digest, SEFS_DIGEST_LEN, hex, sizeof hex) != 1)
        return -1;
    n = snprintf(out, out_size, "%s:%s\n", filename, hex);
    return (n < 0 || (size_t)n >= out_size) ? -1 : 1;
}

int sefs_list_parse_line(const char *line, char *filename_out,
                         unsigned char digest_out[SEFS_DIGEST_LEN])
{
    char buf[SEFS_LIST_LINE_MAX + 1];            /* + 1 for a tolerated CR */
    char *colon;
    size_t len;

    if (line == NULL || filename_out == NULL || digest_out == NULL)
        return -1;
    len = strlen(line);
    if (len >= sizeof buf)
        return -1;
    memcpy(buf, line, len + 1);
    if (len > 0 && buf[len - 1] == '\n') buf[--len] = '\0';
    if (len > 0 && buf[len - 1] == '\r') buf[--len] = '\0';

    colon = strchr(buf, ':');
    if (colon == NULL)
        return -1;
    *colon = '\0';
    if (!sefs_filename_ok(buf) || sefs_hex_decode(colon + 1, digest_out, SEFS_DIGEST_LEN) != 1)
        return -1;
    memcpy(filename_out, buf, strlen(buf) + 1);
    return 1;
}
