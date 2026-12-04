/*
 * sefs_fs.c - SEFS Parts 2 and 3: encrypted file system, files are chains of chunks.
 *
 * No byte layouts here: those live in sefs_format.c. This file does the storage,
 * the encryption (OpenSSL EVP), the integrity checks and the access control.
 *
 * Order of checks on every access:
 *   inputs -> password -> meta digest against sefs.list -> decrypt meta -> owner
 *   -> chunk HMAC -> decrypt chunk.
 * Nothing is decrypted before its integrity value has been verified.
 */
#define _XOPEN_SOURCE 700

#include "sefs_fs.h"
#include "sefs_auth.h"
#include "sefs_format.h"
#include "sefs_log.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#define MAX_STORE_FILE ((size_t)16 * 1024 * 1024)   /* sanity cap for meta and list files */

typedef struct {
    char          name[SEFS_FILENAME_MAX + 1];
    unsigned char digest[SEFS_DIGEST_LEN];
} list_entry;

typedef struct {
    list_entry *items;
    size_t      count;
    int         missing;                         /* sefs.list does not exist */
} file_list;

/* Everything known about one open SEFS file. Initialise to {0}; release with ctx_free(). */
typedef struct {
    file_list      list;
    size_t         index;                        /* this file's entry in list */
    int            is_new;                       /* not in the list yet */
    sefs_meta      meta;
    unsigned char *old_meta;                     /* encrypted meta bytes now on disk */
    size_t         old_meta_len;
} file_ctx;

/* ------------------------------------------------------------------ small helpers */

/* free() that first wipes the memory. Safe with NULL. */
static void wipe_free(void *p, size_t len)
{
    if (p != NULL) {
        OPENSSL_cleanse(p, len);
        free(p);
    }
}

static void ctx_free(file_ctx *c)
{
    free(c->list.items);
    free(c->old_meta);
    sefs_meta_free(&c->meta);
    memset(c, 0, sizeof *c);
}

const char *sefs_store_dir(void)
{
    const char *d = getenv("SEFS_STORE");
    return (d != NULL && d[0] != '\0') ? d : "store";
}

/* Returns malloc'd "<store>/<name><suffix>", or NULL. */
static char *store_path(const char *name, const char *suffix)
{
    const char *dir = sefs_store_dir();
    size_t cap = strlen(dir) + 1 + strlen(name) + strlen(suffix) + 1;
    char *path = malloc(cap);

    if (path != NULL)
        snprintf(path, cap, "%s/%s%s", dir, name, suffix);
    return path;
}

/*
 * Reads a whole regular file of at most max bytes. *out is malloc'd (never NULL on success).
 * Returns 1, 0 if the file does not exist, or -1 on error or if it is too large.
 */
static int read_whole(const char *path, size_t max, unsigned char **out, size_t *out_len)
{
    struct stat st;
    unsigned char *buf = NULL;
    size_t used = 0, cap = 0;
    int fd;

    fd = open(path, O_RDONLY | O_NONBLOCK);      /* NONBLOCK: never hang on a named pipe */
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uintmax_t)st.st_size > max)
        goto fail;

    cap = (size_t)st.st_size + 1;                /* one spare byte detects a growing file */
    buf = malloc(cap);
    if (buf == NULL)
        goto fail;
    for (;;) {
        ssize_t n = read(fd, buf + used, cap - used);
        if (n < 0) {
            if (errno == EINTR) continue;
            goto fail;
        }
        if (n == 0)
            break;
        used += (size_t)n;
        if (used == cap)
            goto fail;
    }
    close(fd);
    *out = buf;
    *out_len = used;
    return 1;

fail:
    wipe_free(buf, cap);
    close(fd);
    return -1;
}

/* Replaces path in one step: temp file in the same directory, fsync, then rename(). */
static int write_atomic(const char *path, const unsigned char *data, size_t len)
{
    size_t cap = strlen(path) + sizeof ".tmpXXXXXX", done = 0;
    char *tmp = malloc(cap);
    int fd, ok;

    if (tmp == NULL)
        return -1;
    snprintf(tmp, cap, "%s.tmpXXXXXX", path);
    fd = mkstemp(tmp);
    if (fd < 0) {
        free(tmp);
        return -1;
    }
    ok = fchmod(fd, S_IRUSR | S_IWUSR) == 0;
    while (ok && done < len) {
        ssize_t n = write(fd, data + done, len - done);
        if (n > 0)
            done += (size_t)n;
        else if (n == 0 || errno != EINTR)
            ok = 0;
    }
    if (ok && fsync(fd) != 0)
        ok = 0;
    if (close(fd) != 0)
        ok = 0;
    if (ok && rename(tmp, path) != 0)
        ok = 0;
    if (!ok)
        unlink(tmp);
    free(tmp);
    return ok ? 1 : -1;
}

/*
 * Is the directory that contains `path` the store, or somewhere below it?
 * Returns 1 yes, 0 no, -1 if that cannot be decided.
 */
static int parent_in_store(const char *path)
{
    const char *slash = strrchr(path, '/');
    char *dir, *real_dir = NULL, *real_store = NULL;
    size_t n;
    int rc = -1;

    if (slash == NULL)
        dir = strdup(".");
    else if (slash == path)
        dir = strdup("/");
    else
        dir = strndup(path, (size_t)(slash - path));
    if (dir == NULL)
        return -1;

    real_dir = realpath(dir, NULL);
    real_store = realpath(sefs_store_dir(), NULL);
    if (real_dir != NULL && real_store != NULL) {
        n = strlen(real_store);
        rc = strncmp(real_dir, real_store, n) == 0 &&
             (real_dir[n] == '\0' || real_dir[n] == '/' || real_store[n - 1] == '/');
    }
    free(dir);
    free(real_dir);
    free(real_store);
    return rc;
}

/* ------------------------------------------------------------------ crypto */

/* AES-128-CTR. The same operation encrypts and decrypts. */
static int aes_ctr(const unsigned char key[SEFS_KEY_LEN], const unsigned char iv[SEFS_IV_LEN],
                   const unsigned char *in, size_t len, unsigned char *out)
{
    EVP_CIPHER_CTX *c;
    int n1 = 0, n2 = 0, ok;

    if (len > INT_MAX)
        return -1;
    c = EVP_CIPHER_CTX_new();
    if (c == NULL)
        return -1;
    ok = EVP_EncryptInit_ex(c, EVP_aes_128_ctr(), NULL, key, iv) == 1 &&
         EVP_EncryptUpdate(c, out, &n1, in, (int)len) == 1 &&
         EVP_EncryptFinal_ex(c, out + n1, &n2) == 1 &&
         (size_t)n1 + (size_t)n2 == len;
    EVP_CIPHER_CTX_free(c);                      /* also wipes the key schedule */
    return ok ? 1 : -1;
}

static int sha256(const unsigned char *in, size_t len, unsigned char out[SEFS_DIGEST_LEN])
{
    unsigned int n = 0;
    return EVP_Digest(in, len, out, &n, EVP_sha256(), NULL) == 1 && n == SEFS_DIGEST_LEN ? 1 : -1;
}

// DESIGN DECISION (brief silent): HMAC input = IV || next name || size || ciphertext = the whole
// chunk file; it also protects the IV, next pointer and size, stronger than ciphertext only
static int chunk_hmac(const unsigned char key[SEFS_KEY_LEN],
                      const unsigned char raw[SEFS_CHUNK_FILE_LEN],
                      unsigned char out[SEFS_DIGEST_LEN])
{
    unsigned int n = 0;
    return HMAC(EVP_sha256(), key, SEFS_KEY_LEN, raw, SEFS_CHUNK_FILE_LEN, out, &n) != NULL &&
           n == SEFS_DIGEST_LEN ? 1 : -1;
}

/* Encrypts or decrypts meta bytes with the master key and master IV (brief slide 12). */
static int meta_crypt(const unsigned char *in, size_t len, unsigned char *out)
{
    unsigned char key[SEFS_KEY_LEN], iv[SEFS_IV_LEN];
    unsigned char *raw = NULL;
    size_t raw_len = 0;
    char *path = store_path(SEFS_MASTER_NAME, "");
    int rc = -1;

    if (path != NULL && read_whole(path, SEFS_MASTER_LEN, &raw, &raw_len) == 1 &&
        sefs_master_decode(raw, raw_len, key, iv) == 1)
        rc = aes_ctr(key, iv, in, len, out);

    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(iv, sizeof iv);
    wipe_free(raw, raw_len);
    free(path);
    return rc;
}

/* Picks an unused random 20-character alphanumeric chunk name. */
static int random_chunk_name(char out[SEFS_CHUNK_NAME_MAX + 1])
{
    static const char set[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    int tries;

    for (tries = 0; tries < 10; tries++) {
        size_t n = 0;
        struct stat st;
        char *path;
        int is_free;

        while (n < SEFS_CHUNK_NAME_MAX) {
            unsigned char b;
            if (RAND_bytes(&b, 1) != 1)
                return -1;
            if (b < 248)                         /* 248 = 4 * 62: keeps every letter equally likely */
                out[n++] = set[b % 62];
        }
        out[n] = '\0';

        path = store_path(out, "");
        if (path == NULL)
            return -1;
        is_free = lstat(path, &st) != 0 && errno == ENOENT;
        free(path);
        if (is_free)
            return 1;
    }
    return -1;
}

/* ------------------------------------------------------------------ master file list */

static size_t list_find(const file_list *l, const char *name)   /* l->count = not found */
{
    size_t i;
    for (i = 0; i < l->count; i++)
        if (strcmp(l->items[i].name, name) == 0)
            break;
    return i;
}

/* Grows the list by one entry. */
static int list_add(file_list *l, const char *name, const unsigned char digest[SEFS_DIGEST_LEN])
{
    list_entry *bigger = realloc(l->items, (l->count + 1) * sizeof *bigger);

    if (bigger == NULL)
        return -1;
    l->items = bigger;
    snprintf(bigger[l->count].name, sizeof bigger[l->count].name, "%s", name);
    memcpy(bigger[l->count].digest, digest, SEFS_DIGEST_LEN);
    l->count++;
    return 1;
}

/* Strict: a malformed or duplicate line is an error, never skipped. Caller frees l->items. */
static int list_load(file_list *l)
{
    char *path = store_path(SEFS_LIST_NAME, "");
    unsigned char *raw = NULL;
    size_t len = 0, pos = 0;
    int rc;

    memset(l, 0, sizeof *l);
    if (path == NULL)
        return -1;
    rc = read_whole(path, MAX_STORE_FILE, &raw, &len);
    free(path);
    if (rc == 0) {
        l->missing = 1;
        return 1;
    }
    if (rc != 1)
        return -1;

    while (pos < len) {
        char line[SEFS_LIST_LINE_MAX + 2], name[SEFS_FILENAME_MAX + 1];
        unsigned char digest[SEFS_DIGEST_LEN];
        unsigned char *nl = memchr(raw + pos, '\n', len - pos);
        size_t n = nl != NULL ? (size_t)(nl - (raw + pos)) + 1 : len - pos;

        if (n >= sizeof line || memchr(raw + pos, 0, n) != NULL)
            goto fail;
        memcpy(line, raw + pos, n);
        line[n] = '\0';
        if (sefs_list_parse_line(line, name, digest) != 1 || list_find(l, name) != l->count ||
            list_add(l, name, digest) != 1)
            goto fail;
        pos += n;
    }
    free(raw);
    return 1;

fail:
    free(raw);
    free(l->items);
    memset(l, 0, sizeof *l);
    return -1;
}

static int list_save(const file_list *l)
{
    char *path = store_path(SEFS_LIST_NAME, "");
    size_t cap = l->count * SEFS_LIST_LINE_MAX + 1, used = 0, i;
    char *text = malloc(cap);
    int rc = -1;

    if (path == NULL || text == NULL)
        goto done;
    for (i = 0; i < l->count; i++) {
        if (sefs_list_format_line(l->items[i].name, l->items[i].digest,
                                  text + used, cap - used) != 1)
            goto done;
        used += strlen(text + used);
    }
    rc = write_atomic(path, (const unsigned char *)text, used);
done:
    free(text);
    free(path);
    return rc;
}

/* ------------------------------------------------------------------ opening files */

static int authenticate(const char *u, const char *p)
{
    char *path = store_path(SEFS_PASSWD_NAME, "");
    int rc = path != NULL ? match_user(u, p, path) : -1;
    free(path);
    return rc;
}

/*
 * Reads, verifies and decrypts the meta file of a listed file; c->list must be loaded.
 * On error the caller still calls ctx_free().
 */
static int open_meta(const char *filename, file_ctx *c)
{
    unsigned char digest[SEFS_DIGEST_LEN];
    unsigned char *plain = NULL;
    char *path;
    int rc;

    c->index = list_find(&c->list, filename);
    if (c->index == c->list.count)
        return -1;

    path = store_path(filename, SEFS_META_SUFFIX);
    if (path == NULL)
        return -1;
    rc = read_whole(path, MAX_STORE_FILE, &c->old_meta, &c->old_meta_len);
    free(path);
    if (rc != 1 || c->old_meta_len == 0)
        return -1;

    if (sha256(c->old_meta, c->old_meta_len, digest) != 1 ||
        CRYPTO_memcmp(digest, c->list.items[c->index].digest, SEFS_DIGEST_LEN) != 0)
        return -1;                               /* meta file was changed outside SEFS */

    plain = malloc(c->old_meta_len);
    if (plain == NULL)
        return -1;
    rc = meta_crypt(c->old_meta, c->old_meta_len, plain);
    if (rc == 1)
        rc = sefs_meta_decode(plain, c->old_meta_len, &c->meta);
    wipe_free(plain, c->old_meta_len);
    if (rc == 1 && c->meta.size > SEFS_MAX_FILE_SIZE)
        rc = -1;
    return rc;
}

/* Full gate used by every operation on an existing file. Caller always calls ctx_free(). */
static int open_owned(const char *u, const char *p, const char *filename, file_ctx *c)
{
    if (!sefs_filename_ok(filename) || authenticate(u, p) != 1)
        return -1;
    if (list_load(&c->list) != 1 || open_meta(filename, c) != 1)
        return -1;
    return strcmp(c->meta.owner, u) == 0 ? 1 : -1;
}

/*
 * Prepares c for a file that is not in the list. Refuses if a meta file with that name
 * is already on disk: it may be another user's data whose list entry was lost.
 */
static int prepare_new(const char *u, const char *filename, file_ctx *c)
{
    struct stat st;
    char *path = store_path(filename, SEFS_META_SUFFIX);
    int is_free;

    if (path == NULL)
        return -1;
    is_free = lstat(path, &st) != 0 && errno == ENOENT;
    free(path);
    if (!is_free)
        return -1;

    c->is_new = 1;
    snprintf(c->meta.owner, sizeof c->meta.owner, "%s", u);
    snprintf(c->meta.start, sizeof c->meta.start, "%s", SEFS_NO_CHUNK);
    snprintf(c->meta.end, sizeof c->meta.end, "%s", SEFS_NO_CHUNK);
    return 1;
}

/* ------------------------------------------------------------------ chunk content */

/* How many chunks a file of this size needs: size / 1024 rounded up. */
static size_t chunks_for(size_t size)
{
    return (size + SEFS_CHUNK_SIZE - 1) / SEFS_CHUNK_SIZE;
}

/*
 * Reads chunk number i and checks it completely: HMAC first, then that it points to the
 * chunk that follows in the meta, and that it is full (or, for the last one, that it holds
 * exactly the rest of the file). Nothing is decrypted here.
 */
static int open_chunk(const sefs_meta *m, uint32_t i, sefs_chunk *chunk)
{
    const sefs_chunk_entry *e = &m->chunks[i];
    const int is_last = i + 1 == m->nchunks;
    const char *next = is_last ? SEFS_NO_CHUNK : m->chunks[i + 1].name;
    const uint64_t size = is_last ? m->size - (uint64_t)i * SEFS_CHUNK_SIZE : SEFS_CHUNK_SIZE;
    unsigned char mac[SEFS_DIGEST_LEN];
    unsigned char *raw = NULL;
    size_t len = 0;
    char *path = store_path(e->name, "");
    int rc = -1;

    if (path == NULL)
        return -1;
    if (read_whole(path, SEFS_CHUNK_FILE_LEN, &raw, &len) == 1 && len == SEFS_CHUNK_FILE_LEN &&
        chunk_hmac(e->key, raw, mac) == 1 && CRYPTO_memcmp(mac, e->hmac, SEFS_DIGEST_LEN) == 0 &&
        sefs_chunk_decode(raw, len, chunk) == 1 &&
        chunk->size == size && strcmp(chunk->next, next) == 0)
        rc = 1;
    free(raw);
    free(path);
    return rc;
}

/* Checks every chunk of the file, in chain order. */
static int check_chunks(const sefs_meta *m)
{
    sefs_chunk chunk;
    uint32_t i;

    for (i = 0; i < m->nchunks; i++)
        if (open_chunk(m, i, &chunk) != 1)
            return -1;
    return 1;
}

/*
 * Verifies and decrypts chunks first .. end-1 into out, which must hold 1024 bytes for each
 * of them (the last chunk brings its zero padding along). The caller wipes out.
 */
static int load_range(const sefs_meta *m, size_t first, size_t end, unsigned char *out)
{
    sefs_chunk chunk;
    size_t i;

    for (i = first; i < end; i++, out += SEFS_CHUNK_SIZE)
        if (open_chunk(m, (uint32_t)i, &chunk) != 1 ||
            aes_ctr(m->chunks[i].key, chunk.iv, chunk.ciphertext, SEFS_CHUNK_SIZE, out) != 1)
            return -1;
    return 1;
}

/* Builds the chunk file bytes for content: zero padding, NEW random IV, encryption. */
static int build_chunk(const unsigned char key[SEFS_KEY_LEN], const char *next,
                       const unsigned char *content, size_t len,
                       unsigned char raw[SEFS_CHUNK_FILE_LEN])
{
    unsigned char padded[SEFS_CHUNK_SIZE] = {0};
    sefs_chunk chunk;
    int rc = -1;

    memset(&chunk, 0, sizeof chunk);
    memcpy(padded, content, len);
    chunk.size = (uint32_t)len;
    snprintf(chunk.next, sizeof chunk.next, "%s", next);
    if (RAND_bytes(chunk.iv, SEFS_IV_LEN) == 1 &&
        aes_ctr(key, chunk.iv, padded, sizeof padded, chunk.ciphertext) == 1)
        rc = sefs_chunk_encode(&chunk, raw);
    OPENSSL_cleanse(padded, sizeof padded);
    return rc;
}

/* Encrypts the meta and saves it; digest receives the SHA-256 of the bytes on disk. */
static int save_meta(const char *path, const sefs_meta *m, unsigned char digest[SEFS_DIGEST_LEN])
{
    unsigned char *plain = NULL, *enc = NULL;
    size_t len = 0;
    int rc = -1;

    if (sefs_meta_encode(m, &plain, &len) != 1)
        return -1;
    enc = malloc(len);
    if (enc != NULL && meta_crypt(plain, len, enc) == 1 && sha256(enc, len, digest) == 1)
        rc = write_atomic(path, enc, len);
    wipe_free(plain, len);
    free(enc);
    return rc;
}

/* Makes the renames done so far durable, so the write order also holds after a power cut. */
static int sync_store(void)
{
    int fd = open(sefs_store_dir(), O_RDONLY | O_DIRECTORY);
    int ok;

    if (fd < 0)
        return -1;
    ok = fsync(fd) == 0;
    if (close(fd) != 0)
        ok = 0;
    return ok ? 1 : -1;
}

/*
 * Gives c->meta room for `need` chunks. Existing chunks keep their name and key, in order;
 * extra ones get a new random name and key. The old array is handed back in *old.
 */
static int plan_chunks(sefs_meta *m, size_t need, sefs_chunk_entry **old, size_t *old_n)
{
    sefs_chunk_entry *e = NULL;
    size_t keep = m->nchunks < need ? m->nchunks : need, i;

    if (need > 0) {
        e = calloc(need, sizeof *e);
        if (e == NULL)
            return -1;
        if (keep > 0)
            memcpy(e, m->chunks, keep * sizeof *e);
        for (i = keep; i < need; i++)
            if (random_chunk_name(e[i].name) != 1 || RAND_bytes(e[i].key, SEFS_KEY_LEN) != 1) {
                wipe_free(e, need * sizeof *e);
                return -1;
            }
    }
    *old = m->chunks;
    *old_n = m->nchunks;
    m->chunks = e;
    m->nchunks = (uint32_t)need;
    snprintf(m->start, sizeof m->start, "%s", need > 0 ? e[0].name : SEFS_NO_CHUNK);
    snprintf(m->end, sizeof m->end, "%s", need > 0 ? e[need - 1].name : SEFS_NO_CHUNK);
    return 1;
}

/* The bytes a chunk file had before we replaced it (data == NULL: there was no file). */
typedef struct {
    unsigned char *data;
    size_t         len;
} backup;

/*
 * Keeps chunks 0 .. first-1 exactly as they are and makes `tail` the file content from byte
 * first * 1024 onwards. If first > 0, the caller guarantees that chunk first-1 is full and
 * that its "next" stays right: either chunk `first` exists already, or the tail is empty.
 *
 * Order on disk: chunks (last one first, so new chunks exist before an old one is touched),
 * then meta, then sefs.list, and only then are left-over chunks deleted.
 * If a step before sefs.list fails, the earlier ones are undone (best effort).
 */
static int store_tail(const char *filename, file_ctx *c, size_t first,
                      const unsigned char *tail, size_t tail_len)
{
    unsigned char raw[SEFS_CHUNK_FILE_LEN], digest[SEFS_DIGEST_LEN];
    sefs_chunk_entry *old = NULL;
    backup *saved = NULL;
    char *meta_path = NULL, *path = NULL;
    size_t old_n = 0, need, i, written;          /* chunks written .. need-1 are replaced */
    int meta_written = 0, committed = 0, rc = -1;

    if (first > SEFS_MAX_FILE_SIZE / SEFS_CHUNK_SIZE ||
        tail_len > SEFS_MAX_FILE_SIZE - first * SEFS_CHUNK_SIZE)
        return -1;
    need = first + chunks_for(tail_len);
    written = need;
    if (plan_chunks(&c->meta, need, &old, &old_n) != 1)
        return -1;
    c->meta.size = first * SEFS_CHUNK_SIZE + tail_len;

    saved = calloc(need - first + 1, sizeof *saved);     /* + 1: never a zero-size request */
    meta_path = store_path(filename, SEFS_META_SUFFIX);
    if (saved == NULL || meta_path == NULL)
        goto done;

    for (i = need; i-- > first; ) {
        sefs_chunk_entry *e = &c->meta.chunks[i];
        const char *next = i + 1 < need ? c->meta.chunks[i + 1].name : SEFS_NO_CHUNK;
        size_t offset = (i - first) * SEFS_CHUNK_SIZE;
        size_t n = tail_len - offset < SEFS_CHUNK_SIZE ? tail_len - offset : SEFS_CHUNK_SIZE;
        backup *b = &saved[i - first];

        free(path);
        path = store_path(e->name, "");
        if (path == NULL)
            goto done;
        if (i < old_n && read_whole(path, MAX_STORE_FILE, &b->data, &b->len) < 0)
            goto done;
        if (build_chunk(e->key, next, tail + offset, n, raw) != 1 ||
            chunk_hmac(e->key, raw, e->hmac) != 1 || write_atomic(path, raw, sizeof raw) != 1)
            goto done;
        written = i;
    }
    if (sync_store() != 1)
        goto done;

    if (save_meta(meta_path, &c->meta, digest) != 1)
        goto done;
    meta_written = 1;
    if (sync_store() != 1)
        goto done;

    if (c->is_new) {
        if (list_add(&c->list, filename, digest) != 1)
            goto done;
    } else {
        memcpy(c->list.items[c->index].digest, digest, SEFS_DIGEST_LEN);
    }
    if (list_save(&c->list) != 1)
        goto done;
    committed = 1;                               /* from here on there is nothing to undo */

    rc = sync_store();
    for (i = need; i < old_n && rc == 1; i++) {  /* chunks the file no longer uses */
        free(path);
        path = store_path(old[i].name, "");
        if (path == NULL || (unlink(path) != 0 && errno != ENOENT))
            rc = -1;
    }

done:
    for (i = written; !committed && i < need; i++) {
        const backup *b = &saved[i - first];
        free(path);
        path = store_path(c->meta.chunks[i].name, "");
        if (path == NULL)
            continue;
        if (b->data != NULL)
            (void)write_atomic(path, b->data, b->len);
        else
            unlink(path);
    }
    if (!committed && meta_written) {
        if (c->is_new)
            unlink(meta_path);
        else
            (void)write_atomic(meta_path, c->old_meta, c->old_meta_len);
    }
    for (i = 0; saved != NULL && i < need - first; i++)
        free(saved[i].data);
    free(saved);
    wipe_free(old, old_n * sizeof *old);
    free(meta_path);
    free(path);
    return rc;
}

/* ------------------------------------------------------------------ public API */

static int create_file_impl(const char *u, const char *p, const char *filename)
{
    file_ctx c = {0};
    int rc = -1;

    if (!sefs_filename_ok(filename) || authenticate(u, p) != 1)
        return SEFS_ERROR;
    if (list_load(&c.list) == 1 && list_find(&c.list, filename) == c.list.count &&
        prepare_new(u, filename, &c) == 1)
        rc = store_tail(filename, &c, 0, NULL, 0);
    ctx_free(&c);
    return rc;
}

static int delete_file_impl(const char *u, const char *p, const char *filename)
{
    file_ctx c = {0};
    char *path;
    uint32_t i;
    int rc = -1;

    if (open_owned(u, p, filename, &c) != 1)
        goto done;

    /* List first: if we crash after this, leftovers are unreferenced, not "broken files". */
    memmove(&c.list.items[c.index], &c.list.items[c.index + 1],
            (c.list.count - c.index - 1) * sizeof *c.list.items);
    c.list.count--;
    if (list_save(&c.list) != 1)
        goto done;

    rc = 1;
    path = store_path(filename, SEFS_META_SUFFIX);
    if (path == NULL || unlink(path) != 0)
        rc = -1;
    free(path);
    for (i = 0; i < c.meta.nchunks; i++) {
        path = store_path(c.meta.chunks[i].name, "");
        if (path == NULL || (unlink(path) != 0 && errno != ENOENT))
            rc = -1;
        free(path);
    }
done:
    ctx_free(&c);
    return rc;
}

static int encrypt_file_impl(const char *u, const char *p, const char *filename, size_t *nbytes)
{
    file_ctx c = {0};
    unsigned char *content = NULL;
    size_t len = 0;
    int rc = -1;

    if (!sefs_filename_ok(filename) || authenticate(u, p) != 1)
        return SEFS_ERROR;
    /* Never treat SEFS's own files (master.key, passwd) as user input. */
    if (parent_in_store(filename) != 0)
        return SEFS_ERROR;
    if (read_whole(filename, SEFS_MAX_FILE_SIZE, &content, &len) != 1)
        return SEFS_ERROR;

    if (list_load(&c.list) != 1)
        goto done;
    if (list_find(&c.list, filename) == c.list.count) {
        if (prepare_new(u, filename, &c) != 1)
            goto done;
    } else if (open_meta(filename, &c) != 1 || strcmp(c.meta.owner, u) != 0) {
        goto done;
    }
    rc = store_tail(filename, &c, 0, content, len);
    *nbytes = len;
done:
    wipe_free(content, len);
    ctx_free(&c);
    return rc;
}

static int decrypt_file_impl(const char *u, const char *p, const char *filename,
                             const char *pfilename, size_t *nbytes)
{
    file_ctx c = {0};
    unsigned char *content = NULL;
    size_t cap = 0;
    int rc = -1;

    if (pfilename == NULL || pfilename[0] == '\0')
        return SEFS_ERROR;
    if (open_owned(u, p, filename, &c) != 1 ||
        parent_in_store(pfilename) != 0)         /* no plaintext in the store */
        goto done;

    cap = (size_t)c.meta.nchunks * SEFS_CHUNK_SIZE + 1;
    content = malloc(cap);
    /* every chunk is verified before the first plaintext byte is written */
    if (content != NULL && load_range(&c.meta, 0, c.meta.nchunks, content) == 1)
        rc = write_atomic(pfilename, content, (size_t)c.meta.size);
    *nbytes = (size_t)c.meta.size;
done:
    wipe_free(content, cap);
    ctx_free(&c);
    return rc;
}

static char *read_from_file_impl(const char *u, const char *p, const char *filename,
                                 int position, int len, size_t *nbytes)
{
    file_ctx c = {0};
    unsigned char *buf = NULL;
    char *result = NULL;
    size_t pos, n, first, end, cap = 0;

    if (position < 0 || len < 0)
        return NULL;
    pos = (size_t)position;
    if (open_owned(u, p, filename, &c) != 1 || pos > c.meta.size)
        goto done;

    n = (size_t)c.meta.size - pos;
    if ((size_t)len < n)
        n = (size_t)len;
    first = pos / SEFS_CHUNK_SIZE;               /* only the chunks that overlap the range */
    end = n > 0 ? chunks_for(pos + n) : first;

    cap = (end - first) * SEFS_CHUNK_SIZE + 1;
    buf = malloc(cap);
    if (buf == NULL || load_range(&c.meta, first, end, buf) != 1)
        goto done;
    result = malloc(n + 1);
    if (result != NULL) {
        if (n > 0)
            memcpy(result, buf + (pos - first * SEFS_CHUNK_SIZE), n);
        result[n] = '\0';
        *nbytes = n;
    }
done:
    wipe_free(buf, cap);
    ctx_free(&c);
    return result;
}

static int write_to_file_impl(const char *u, const char *p, const char *filename, int position,
                              const char *newcontent, size_t *nbytes)
{
    file_ctx c = {0};
    unsigned char *tail = NULL;
    size_t add, size, pos, first, base, cap = 0;
    int rc = -1;

    if (position < 0 || newcontent == NULL)
        return SEFS_ERROR;
    add = strlen(newcontent);
    pos = (size_t)position;

    if (open_owned(u, p, filename, &c) != 1)
        goto done;
    size = (size_t)c.meta.size;                  /* open_meta checked it against the cap */
    if (pos > size || add > SEFS_MAX_FILE_SIZE - size)
        goto done;

    /*
     * Everything before chunk `first` stays untouched on disk. One special case: when we
     * append after a completely full last chunk, that chunk's "next" must change from NULL
     * to the new chunk, so it has to be rewritten too.
     */
    first = pos / SEFS_CHUNK_SIZE;
    if (add > 0 && first > 0 && first == c.meta.nchunks)
        first--;
    base = first * SEFS_CHUNK_SIZE;

    cap = (c.meta.nchunks - first) * SEFS_CHUNK_SIZE + add + 1;
    tail = malloc(cap);
    if (tail == NULL || load_range(&c.meta, first, c.meta.nchunks, tail) != 1)
        goto done;
    memmove(tail + (pos - base) + add, tail + (pos - base), size - pos);   /* shift what follows */
    memcpy(tail + (pos - base), newcontent, add);
    rc = store_tail(filename, &c, first, tail, size - base + add);
    *nbytes = add;
done:
    wipe_free(tail, cap);
    ctx_free(&c);
    return rc;
}

static int file_size_impl(const char *u, const char *p, const char *filename)
{
    file_ctx c = {0};
    int rc = -1;

    if (open_owned(u, p, filename, &c) == 1 && c.meta.size <= INT_MAX)
        rc = (int)c.meta.size;
    ctx_free(&c);
    return rc;
}

static int file_integrity_check_impl(const char *u, const char *p, const char *filename)
{
    file_ctx c = {0};
    int rc = -1;

    if (open_owned(u, p, filename, &c) == 1)     /* verifies the meta digest */
        rc = check_chunks(&c.meta);              /* verifies every chunk and the chain */
    ctx_free(&c);
    return rc;
}

/* 1 if the store holds no .meta file, 0 if it does, -1 on error. */
static int no_meta_files(void)
{
    DIR *d = opendir(sefs_store_dir());
    struct dirent *e;
    const size_t slen = strlen(SEFS_META_SUFFIX);
    int rc = 1;

    if (d == NULL)
        return -1;
    errno = 0;
    while (rc == 1 && (e = readdir(d)) != NULL) {
        size_t n = strlen(e->d_name);
        if (n > slen && strcmp(e->d_name + n - slen, SEFS_META_SUFFIX) == 0)
            rc = 0;
    }
    if (rc == 1 && errno != 0)
        rc = -1;
    closedir(d);
    return rc;
}

static int system_health_check_impl(void)
{
    file_list list;
    unsigned char probe = 0;
    size_t i;
    int rc = 1;

    if (meta_crypt(&probe, 1, &probe) != 1)      /* is master.key present and valid? */
        return SEFS_ERROR;
    if (list_load(&list) != 1)
        return SEFS_ERROR;
    if (list.missing)                            /* fine only if there are no files at all */
        return no_meta_files() == 1 ? SEFS_OKAY : SEFS_ERROR;

    for (i = 0; i < list.count && rc == 1; i++) {
        file_ctx c = {0};
        if (list_load(&c.list) != 1 || open_meta(list.items[i].name, &c) != 1 ||
            check_chunks(&c.meta) != 1)
            rc = -1;
        ctx_free(&c);
    }
    free(list.items);
    return rc;
}

/* ------------------------------------------------------------------ event logging (Phase 7) */

/*
 * The public functions below keep the exact signatures of Parts 2 and 3. Each one runs the
 * unchanged *_impl function and, only if SEFS_EVENT_LOG is set, appends one event line.
 * With logging off the only extra work is one getenv().
 */

/*
 * After a failure: why did it fail? The checks are repeated in the same order as the real gate
 * (inputs, password, list, meta, owner, chunks). Only for the log; the return value of the SEFS
 * function is already decided and is never changed.
 *   bad_args: the function's own argument check failed (position < 0, missing content, ...).
 *   position: for read/write, the requested position (else SEFS_LOG_NA).
 *   pfilename: for decrypt, the output path (else NULL).
 */
static int classify_failure(int op, const char *u, const char *p, const char *filename,
                            int bad_args, long position, const char *pfilename)
{
    file_ctx c = {0};
    int result = SEFS_R_ERROR;

    if (op == SEFS_OP_HEALTH) {
        unsigned char probe = 0;
        if (meta_crypt(&probe, 1, &probe) != 1 || list_load(&c.list) != 1)
            return SEFS_R_ERROR;                 /* master.key or sefs.list unusable */
        ctx_free(&c);
        return SEFS_R_INTEGRITY_FAIL;            /* some file failed its check */
    }

    if (bad_args || !sefs_filename_ok(filename))
        return SEFS_R_INVALID;
    if (authenticate(u, p) != 1)
        return SEFS_R_AUTH_FAIL;
    if (list_load(&c.list) != 1) {
        result = SEFS_R_INTEGRITY_FAIL;          /* sefs.list malformed */
        goto done;
    }

    if (op == SEFS_OP_CREATE) {
        struct stat st;
        char *path = store_path(filename, SEFS_META_SUFFIX);
        int meta_exists = path != NULL && lstat(path, &st) == 0;
        free(path);
        if (list_find(&c.list, filename) != c.list.count || meta_exists)
            result = SEFS_R_INVALID;             /* the name is already used */
        goto done;
    }
    if (op == SEFS_OP_ENCRYPT) {
        struct stat st;
        if (parent_in_store(filename) != 0) {
            result = SEFS_R_INVALID;             /* source would be a SEFS file itself */
            goto done;
        }
        if (stat(filename, &st) != 0) {
            result = SEFS_R_NOT_FOUND;           /* no plaintext source file */
            goto done;
        }
        if (list_find(&c.list, filename) == c.list.count)
            goto done;                           /* new name: some other error */
    }

    if (list_find(&c.list, filename) == c.list.count) {
        result = SEFS_R_NOT_FOUND;
        goto done;
    }
    if (open_meta(filename, &c) != 1) {
        result = SEFS_R_INTEGRITY_FAIL;          /* meta missing, altered or undecodable */
        goto done;
    }
    if (strcmp(c.meta.owner, u) != 0) {
        result = SEFS_R_NOT_OWNER;
        goto done;
    }
    if ((op == SEFS_OP_READ || op == SEFS_OP_WRITE) && position >= 0 &&
        (uint64_t)position > c.meta.size) {
        result = SEFS_R_INVALID;                 /* beyond the end of the file */
        goto done;
    }
    if (op == SEFS_OP_DECRYPT && parent_in_store(pfilename) != 0) {
        result = SEFS_R_INVALID;                 /* output path inside the store */
        goto done;
    }
    if ((op == SEFS_OP_READ || op == SEFS_OP_WRITE || op == SEFS_OP_DECRYPT ||
         op == SEFS_OP_CHECK) && check_chunks(&c.meta) != 1)
        result = SEFS_R_INTEGRITY_FAIL;          /* a chunk is missing, altered or out of order */
done:
    ctx_free(&c);
    return result;
}

/* Logs the end of an operation on a file. ok: did the SEFS function succeed? */
static void log_end(int op, const char *u, const char *p, const char *filename, int ok,
                    int bad_args, long position, long length, size_t nbytes,
                    const char *pfilename, const struct timespec *t0)
{
    int result = ok ? SEFS_R_OK
                    : classify_failure(op, u, p, filename, bad_args, position, pfilename);
    sefs_log_event(op, u, filename, position, length, ok ? nbytes : 0, result, t0);
}

int create_file(const char *u, const char *p, const char *filename)
{
    struct timespec t0;
    int on = sefs_log_enabled(), rc;

    if (on) sefs_log_now(&t0);
    rc = create_file_impl(u, p, filename);
    if (on) log_end(SEFS_OP_CREATE, u, p, filename, rc == SEFS_OKAY, 0, SEFS_LOG_NA, SEFS_LOG_NA,
                    0, NULL, &t0);
    return rc;
}

int delete_file(const char *u, const char *p, const char *filename)
{
    struct timespec t0;
    int on = sefs_log_enabled(), rc;

    if (on) sefs_log_now(&t0);
    rc = delete_file_impl(u, p, filename);
    if (on) log_end(SEFS_OP_DELETE, u, p, filename, rc == SEFS_OKAY, 0, SEFS_LOG_NA, SEFS_LOG_NA,
                    0, NULL, &t0);
    return rc;
}

int encrypt_file(const char *u, const char *p, const char *filename)
{
    struct timespec t0;
    size_t nb = 0;
    int on = sefs_log_enabled(), rc;

    if (on) sefs_log_now(&t0);
    rc = encrypt_file_impl(u, p, filename, &nb);
    if (on) log_end(SEFS_OP_ENCRYPT, u, p, filename, rc == SEFS_OKAY, 0, SEFS_LOG_NA, SEFS_LOG_NA,
                    nb, NULL, &t0);
    return rc;
}

int decrypt_file(const char *u, const char *p, const char *filename, const char *pfilename)
{
    struct timespec t0;
    size_t nb = 0;
    int on = sefs_log_enabled(), rc;

    if (on) sefs_log_now(&t0);
    rc = decrypt_file_impl(u, p, filename, pfilename, &nb);
    if (on) log_end(SEFS_OP_DECRYPT, u, p, filename, rc == SEFS_OKAY,
                    pfilename == NULL || pfilename[0] == '\0', SEFS_LOG_NA, SEFS_LOG_NA,
                    nb, pfilename, &t0);
    return rc;
}

char *read_from_file(const char *u, const char *p, const char *filename, int position, int len)
{
    struct timespec t0;
    size_t nb = 0;
    int on = sefs_log_enabled();
    char *result;

    if (on) sefs_log_now(&t0);
    result = read_from_file_impl(u, p, filename, position, len, &nb);
    if (on) log_end(SEFS_OP_READ, u, p, filename, result != NULL, position < 0 || len < 0,
                    position < 0 ? SEFS_LOG_NA : position, len < 0 ? SEFS_LOG_NA : len,
                    nb, NULL, &t0);
    return result;
}

int write_to_file(const char *u, const char *p, const char *filename, int position,
                  const char *newcontent)
{
    struct timespec t0;
    size_t nb = 0;
    int on = sefs_log_enabled(), rc;

    if (on) sefs_log_now(&t0);
    rc = write_to_file_impl(u, p, filename, position, newcontent, &nb);
    if (on) log_end(SEFS_OP_WRITE, u, p, filename, rc == SEFS_OKAY,
                    position < 0 || newcontent == NULL, position < 0 ? SEFS_LOG_NA : position,
                    newcontent == NULL ? SEFS_LOG_NA : (long)strlen(newcontent), nb, NULL, &t0);
    return rc;
}

int file_size(const char *u, const char *p, const char *filename)
{
    struct timespec t0;
    int on = sefs_log_enabled(), rc;

    if (on) sefs_log_now(&t0);
    rc = file_size_impl(u, p, filename);
    if (on) log_end(SEFS_OP_SIZE, u, p, filename, rc >= 0, 0, SEFS_LOG_NA, SEFS_LOG_NA,
                    0, NULL, &t0);
    return rc;
}

int file_integrity_check(const char *u, const char *p, const char *filename)
{
    struct timespec t0;
    int on = sefs_log_enabled(), rc;

    if (on) sefs_log_now(&t0);
    rc = file_integrity_check_impl(u, p, filename);
    if (on) log_end(SEFS_OP_CHECK, u, p, filename, rc == SEFS_OKAY, 0, SEFS_LOG_NA, SEFS_LOG_NA,
                    0, NULL, &t0);
    return rc;
}

int system_health_check(void)
{
    struct timespec t0;
    int on = sefs_log_enabled(), rc;

    if (on) sefs_log_now(&t0);
    rc = system_health_check_impl();
    if (on) log_end(SEFS_OP_HEALTH, NULL, NULL, NULL, rc == SEFS_OKAY, 0, SEFS_LOG_NA, SEFS_LOG_NA,
                    0, NULL, &t0);
    return rc;
}
