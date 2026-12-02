/*
 * test_full.c - tests for SEFS Part 3 (full SEFS, many chunks per file).
 * Run from the project root with:  make test      (and  make valgrind)
 *
 * Every test starts with setup(): a new temporary directory containing an empty store.
 * Some tests open the meta file with the master key, to see the chunk order or to forge
 * a store whose digests are all correct but whose structure is wrong.
 */
#define _XOPEN_SOURCE 700

#include "sefs_auth.h"
#include "sefs_format.h"
#include "sefs_fs.h"

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>

static int passed = 0, failed = 0;

#define CHECK(cond, name) do {                                   \
        if (cond) { passed++; printf("  PASS  %s\n", name); }    \
        else      { failed++; printf("  FAIL  %s  (line %d)\n", name, __LINE__); } \
    } while (0)

/* Setup problems are not test results: stop at once. */
#define MUST(cond) do {                                          \
        if (!(cond)) { printf("SETUP FAILED: %s (line %d)\n", #cond, __LINE__); exit(2); } \
    } while (0)

#define ALICE "alice01"
#define APASS "Alice#Pass12"
#define BOB   "bobby01"
#define BPASS "Bobby#Pass12"
#define F     "f.txt"                /* the file most tests work on */
#define FMETA "st/f.txt.meta"
#define CS    SEFS_CHUNK_SIZE
#define RAW   SEFS_CHUNK_FILE_LEN

static char root[PATH_MAX];
static char keygen[PATH_MAX + 32];
static char work[64];

/* ------------------------------------------------------------------ helpers */

static int run_keygen(void)
{
    int status;
    pid_t pid;

    fflush(stdout);
    pid = fork();
    MUST(pid >= 0);
    if (pid == 0) {
        int null = open("/dev/null", O_WRONLY);
        if (null >= 0) { dup2(null, 1); dup2(null, 2); }
        execl(keygen, keygen, (char *)NULL);
        _exit(127);
    }
    MUST(waitpid(pid, &status, 0) == pid);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void setup(void)
{
    char store[128];
    snprintf(work, sizeof work, "/tmp/sefs_test_full_XXXXXX");
    MUST(mkdtemp(work) != NULL);
    MUST(chdir(work) == 0);
    snprintf(store, sizeof store, "%s/st", work);
    MUST(setenv("SEFS_STORE", store, 1) == 0);
    MUST(run_keygen() == 0);
    MUST(register_user(ALICE, APASS, "st/passwd") == 1);
    MUST(register_user(BOB, BPASS, "st/passwd") == 1);
}

static void empty_dir(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    char path[1024];
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        unlink(path);
    }
    closedir(d);
}

static void teardown(void)
{
    empty_dir("st");
    rmdir("st");
    empty_dir(".");
    MUST(chdir(root) == 0);
    MUST(rmdir(work) == 0);
}

static void put(const char *path, const void *data, size_t len)
{
    FILE *fp = fopen(path, "wb");
    MUST(fp != NULL);
    MUST(fwrite(data, 1, len, fp) == len);
    MUST(fclose(fp) == 0);
}

static long get(const char *path, void *buf, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    size_t n;
    if (!fp) return -1;
    n = fread(buf, 1, cap, fp);
    fclose(fp);
    return (long)n;
}

static int exists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

/* Number of files in the store; *chunks counts those with a 20-character chunk name. */
static int store_files(int *chunks)
{
    DIR *d = opendir("st");
    struct dirent *e;
    int n = 0;
    MUST(d != NULL);
    *chunks = 0;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        n++;
        if (strlen(e->d_name) == SEFS_CHUNK_NAME_MAX && sefs_chunk_name_ok(e->d_name))
            (*chunks)++;
    }
    closedir(d);
    return n;
}

static int chunk_files(void)
{
    int n;
    (void)store_files(&n);
    return n;
}

static void flip_byte(const char *path, long offset)
{
    FILE *fp = fopen(path, "r+b");
    int c;
    MUST(fp != NULL);
    MUST(fseek(fp, offset, SEEK_SET) == 0 && (c = fgetc(fp)) != EOF);
    MUST(fseek(fp, offset, SEEK_SET) == 0 && fputc(c ^ 1, fp) != EOF);
    MUST(fclose(fp) == 0);
}

/* Readable text without zero bytes; differs from chunk to chunk. Not NUL-terminated. */
static void fill_text(char *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++)
        buf[i] = (char)('a' + (i + i / 26 + i / CS * 5) % 26);
}

/* Makes F a new file of `len` text bytes, also left in buf. */
static void make_file(char *buf, size_t len)
{
    fill_text(buf, len);
    put(F, buf, len);
    MUST(encrypt_file(ALICE, APASS, F) == 1);
}

static int content_is(const char *want, size_t len)
{
    char *s = read_from_file(ALICE, APASS, F, 0, INT_MAX);
    int ok = s != NULL && file_size(ALICE, APASS, F) == (int)len && memcmp(s, want, len) == 0;
    free(s);
    return ok;
}

/* Does reading [pos, pos+len) return exactly the n bytes at want? */
static int reads(int pos, int len, const char *want, size_t n)
{
    char *s = read_from_file(ALICE, APASS, F, pos, len);
    int ok = s != NULL && strlen(s) == n && memcmp(s, want, n) == 0;
    free(s);
    return ok;
}

static int read_fails(int pos, int len)
{
    char *s = read_from_file(ALICE, APASS, F, pos, len);
    int ok = s == NULL;
    free(s);
    return ok;
}

/* Both integrity functions must give the same answer `want`. */
static int both(int want)
{
    return file_integrity_check(ALICE, APASS, F) == want && system_health_check() == want;
}

/* ---- looking inside the store with the master key ---- */

static void master_crypt(const unsigned char *in, size_t len, unsigned char *out)
{
    unsigned char mk[SEFS_MASTER_LEN], key[SEFS_KEY_LEN], iv[SEFS_IV_LEN];
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0;
    MUST(c != NULL && get("st/master.key", mk, sizeof mk) == SEFS_MASTER_LEN);
    MUST(sefs_master_decode(mk, sizeof mk, key, iv) == 1);
    MUST(EVP_EncryptInit_ex(c, EVP_aes_128_ctr(), NULL, key, iv) == 1 &&
         EVP_EncryptUpdate(c, out, &n, in, (int)len) == 1 && (size_t)n == len);
    EVP_CIPHER_CTX_free(c);
}

/* Returns the decrypted meta text of F (NUL-terminated, caller frees). */
static char *meta_text(size_t *len)
{
    struct stat st;
    unsigned char *enc;
    char *text;
    MUST(stat(FMETA, &st) == 0);
    *len = (size_t)st.st_size;
    enc = malloc(*len + 1);
    text = malloc(*len + 1);
    MUST(enc != NULL && text != NULL && get(FMETA, enc, *len) == (long)*len);
    master_crypt(enc, *len, (unsigned char *)text);
    text[*len] = '\0';
    free(enc);
    return text;
}

/* Encrypts text as the meta of F and fixes sefs.list, in which F must be the only file. */
static void forge_meta(const char *text, size_t len)
{
    unsigned char *enc = malloc(len), digest[SEFS_DIGEST_LEN];
    char line[SEFS_LIST_LINE_MAX + 1];
    MUST(enc != NULL);
    master_crypt((const unsigned char *)text, len, enc);
    MUST(EVP_Digest(enc, len, digest, NULL, EVP_sha256(), NULL) == 1);
    MUST(sefs_list_format_line(F, digest, line, sizeof line) == 1);
    put(FMETA, enc, len);
    put("st/sefs.list", line, strlen(line));
    free(enc);
}

static void load_meta(sefs_meta *m)          /* release with sefs_meta_free() */
{
    size_t len;
    char *text = meta_text(&len);
    MUST(sefs_meta_decode((const unsigned char *)text, len, m) == 1);
    free(text);
}

static void chunk_path(const sefs_meta *m, uint32_t i, char path[64])
{
    MUST(i < m->nchunks);
    snprintf(path, 64, "st/%s", m->chunks[i].name);
}

static void get_chunk(const sefs_meta *m, uint32_t i, unsigned char raw[RAW])
{
    char path[64];
    chunk_path(m, i, path);
    MUST(get(path, raw, RAW) == RAW);
}

/* Rewrites chunk i with another next name and size, with a CORRECT HMAC, and forges the meta. */
static void forge_chunk(sefs_meta *m, uint32_t i, const char *next, uint32_t size)
{
    unsigned char raw[RAW], *text;
    sefs_chunk c;
    size_t len;
    char path[64];
    get_chunk(m, i, raw);
    MUST(sefs_chunk_decode(raw, RAW, &c) == 1);
    snprintf(c.next, sizeof c.next, "%s", next);
    c.size = size;
    MUST(sefs_chunk_encode(&c, raw) == 1);
    MUST(HMAC(EVP_sha256(), m->chunks[i].key, SEFS_KEY_LEN, raw, RAW, m->chunks[i].hmac, NULL));
    chunk_path(m, i, path);
    put(path, raw, RAW);
    MUST(sefs_meta_encode(m, &text, &len) == 1);
    forge_meta((const char *)text, len);
    free(text);
}

/*
 * Walks the chain through the chunk files themselves, independent of the code under test:
 * start -> next -> ... -> NULL, in meta order, all chunks full except perhaps the last,
 * ceil(size/1024) chunks, and no other chunk files in the store.
 */
static int chain_ok(size_t size)
{
    sefs_meta m;
    sefs_chunk c;
    unsigned char raw[RAW];
    size_t need = size / CS + (size % CS != 0), total = 0;
    char name[SEFS_NEXT_LEN], last[SEFS_NEXT_LEN] = "NULL";
    uint32_t i;
    int ok;

    load_meta(&m);
    ok = m.size == size && m.nchunks == need && chunk_files() == (int)need;
    snprintf(name, sizeof name, "%s", m.start);
    for (i = 0; ok && i < m.nchunks; i++) {
        ok = strcmp(name, m.chunks[i].name) == 0 && strlen(name) == SEFS_CHUNK_NAME_MAX;
        if (!ok) break;
        get_chunk(&m, i, raw);
        MUST(sefs_chunk_decode(raw, RAW, &c) == 1);
        ok = i + 1 == m.nchunks || c.size == CS;
        total += c.size;
        memcpy(last, name, sizeof last);
        memcpy(name, c.next, sizeof name);
    }
    ok = ok && strcmp(name, "NULL") == 0 && strcmp(last, m.end) == 0 && total == size;
    sefs_meta_free(&m);
    return ok;
}

/* ------------------------------------------------------------------ tests */

static void test_round_trip(void)
{
    static const size_t sizes[] = {0, 1, 1023, 1024, 1025, 2047, 2048, 2049, 5000, 1048576};
    const size_t max = 1048576;
    unsigned char *in = malloc(max), *out = malloc(max + 1);
    char label[96];
    size_t i;

    printf("Round trip at many sizes\n");
    MUST(in != NULL && out != NULL);
    setup();
    for (i = 0; i < max; i++)
        in[i] = (unsigned char)(i * 7 + i / 256 + i / 65536);    /* all byte values, zeros too */
    for (i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        size_t n = sizes[i];
        put(F, in, n);
        snprintf(label, sizeof label, "%zu bytes: encrypt", n);
        CHECK(encrypt_file(ALICE, APASS, F) == 1, label);
        snprintf(label, sizeof label, "%zu bytes: decrypted file identical", n);
        CHECK(decrypt_file(ALICE, APASS, F, "out.bin") == 1 &&
              get("out.bin", out, max + 1) == (long)n && memcmp(in, out, n) == 0, label);
        snprintf(label, sizeof label, "%zu bytes: %zu chunk(s), chain valid", n,
                 n / CS + (n % CS != 0));
        CHECK(chain_ok(n), label);
        snprintf(label, sizeof label, "%zu bytes: size and integrity OK", n);
        CHECK(file_size(ALICE, APASS, F) == (int)n && both(1), label);
        MUST(delete_file(ALICE, APASS, F) == 1 && chunk_files() == 0);
    }
    free(in);
    free(out);
    teardown();
}

static void test_replace_and_cap(void)
{
    char buf[5000], *huge;
    sefs_meta a, b;
    int fd, n;

    printf("Replacing content, and the 16 MiB cap\n");
    setup();
    make_file(buf, 5000);
    load_meta(&a);
    make_file(buf, 1500);
    load_meta(&b);
    CHECK(chain_ok(1500) && content_is(buf, 1500) && both(1),
          "replacing 5 chunks by 2 deletes the 3 left over");
    CHECK(strcmp(a.chunks[0].name, b.chunks[0].name) == 0 &&
          strcmp(a.chunks[1].name, b.chunks[1].name) == 0 &&
          memcmp(a.chunks[0].key, b.chunks[0].key, SEFS_KEY_LEN) == 0,
          "the remaining chunks keep their names and keys");
    sefs_meta_free(&a);
    sefs_meta_free(&b);

    fd = open("huge.bin", O_WRONLY | O_CREAT, 0600);
    MUST(fd >= 0 && ftruncate(fd, (off_t)SEFS_MAX_FILE_SIZE + 1) == 0 && close(fd) == 0);
    n = store_files(&fd);
    CHECK(encrypt_file(ALICE, APASS, "huge.bin") == -1 && store_files(&fd) == n,
          "encrypting 16 MiB + 1 rejected, nothing left behind");
    huge = malloc(SEFS_MAX_FILE_SIZE);
    MUST(huge != NULL);
    memset(huge, 'h', SEFS_MAX_FILE_SIZE);
    huge[SEFS_MAX_FILE_SIZE - 1500 + 1] = '\0';          /* one byte too many */
    CHECK(write_to_file(ALICE, APASS, F, 1500, huge) == -1 && content_is(buf, 1500) &&
          chain_ok(1500), "write that would pass the cap rejected, content kept");
    free(huge);
    teardown();
}

static void test_append(void)
{
    char buf[8192], add[3001];
    unsigned char r0[RAW], r1[RAW], r2[RAW], now[RAW];
    sefs_meta a, b;

    printf("Append\n");
    setup();
    make_file(buf, 2500);                        /* 3 chunks, 452 bytes in the last */
    load_meta(&a);
    get_chunk(&a, 0, r0); get_chunk(&a, 1, r1); get_chunk(&a, 2, r2);

    memset(add, 'X', sizeof add);
    add[100] = '\0';
    CHECK(write_to_file(ALICE, APASS, F, 2500, add) == 1, "append 100 bytes that fit");
    memcpy(buf + 2500, add, 100);
    load_meta(&b);
    CHECK(content_is(buf, 2600) && chain_ok(2600) && both(1), "content correct, chain valid");
    CHECK(b.nchunks == 3 && strcmp(a.chunks[2].name, b.chunks[2].name) == 0 &&
          memcmp(a.chunks[2].key, b.chunks[2].key, SEFS_KEY_LEN) == 0,
          "same chunk count, same last chunk name and key");
    get_chunk(&b, 2, now);
    CHECK(memcmp(now, r2, SEFS_IV_LEN) != 0, "last chunk got a new IV");
    get_chunk(&b, 0, now);
    CHECK(memcmp(now, r0, RAW) == 0, "first chunk file unchanged");
    get_chunk(&b, 1, now);
    CHECK(memcmp(now, r1, RAW) == 0, "second chunk file unchanged");
    sefs_meta_free(&b);

    add[100] = 'X';
    add[1500] = '\0';                            /* 2600 + 1500 = 4100 -> 5 chunks */
    CHECK(write_to_file(ALICE, APASS, F, 2600, add) == 1, "append across a boundary");
    memcpy(buf + 2600, add, 1500);
    load_meta(&b);
    CHECK(content_is(buf, 4100) && chain_ok(4100) && both(1), "content correct, chain valid");
    CHECK(b.nchunks == 5 && strcmp(a.chunks[2].name, b.chunks[2].name) == 0,
          "exactly 2 chunks added after the filled one");
    sefs_meta_free(&a);
    sefs_meta_free(&b);

    make_file(buf, 2048);                        /* last chunk completely full */
    load_meta(&a);
    get_chunk(&a, 0, r0); get_chunk(&a, 1, r1);
    CHECK(write_to_file(ALICE, APASS, F, 2048, "end") == 1, "append after a full last chunk");
    memcpy(buf + 2048, "end", 3);
    load_meta(&b);
    CHECK(content_is(buf, 2051) && chain_ok(2051) && both(1), "one new chunk, chain valid");
    get_chunk(&b, 0, now);
    CHECK(memcmp(now, r0, RAW) == 0, "chunk 0 unchanged");
    get_chunk(&b, 1, now);
    CHECK(strcmp(a.chunks[1].name, b.chunks[1].name) == 0 && memcmp(now, r1, SEFS_IV_LEN) != 0 &&
          strcmp((const char *)now + SEFS_IV_LEN, b.chunks[2].name) == 0,
          "old last chunk: same name, new IV, next points to the new chunk");
    sefs_meta_free(&a);
    sefs_meta_free(&b);

    MUST(delete_file(ALICE, APASS, F) == 1 && create_file(ALICE, APASS, F) == 1);
    add[1500] = 'X';
    add[3000] = '\0';
    CHECK(write_to_file(ALICE, APASS, F, 0, add) == 1 && content_is(add, 3000) && chain_ok(3000),
          "first write into an empty file makes 3 chunks");
    CHECK(write_to_file(ALICE, APASS, F, 3001, "x") == -1 && content_is(add, 3000),
          "position > size rejected, content kept");
    CHECK(write_to_file(ALICE, APASS, F, 3000, "") == 1 && content_is(add, 3000) &&
          chain_ok(3000) && both(1), "appending nothing changes nothing");
    teardown();
}

static void test_insert(void)
{
    static const struct { size_t size, pos, add; const char *name; } t[] = {
        {4500,    0,   10, "at the start"},
        {4500, 1500,   10, "inside a middle chunk"},
        {4500, 2048,   10, "exactly at a chunk boundary"},
        {4500, 4490,   10, "near the end"},
        {4500, 1500, 3000, "3000 bytes inside a middle chunk"},
        {4500, 2047, 1024, "1024 bytes just before a boundary"},
        {4096, 1024,    1, "1 byte, all chunks full"},
        {4096, 3072, 1024, "a whole chunk at the last boundary"},
    };
    char want[8192], add[3001], label[128];
    unsigned char before[8][RAW], now[RAW];
    size_t i;
    uint32_t k;

    printf("Insert (compared with the same edit on a plain buffer)\n");
    setup();
    for (i = 0; i < sizeof t / sizeof t[0]; i++) {
        size_t pos = t[i].pos, n = t[i].add, size = t[i].size;
        int same = 1, names = 1, fresh = 1;
        sefs_meta a, b;

        make_file(want, size);
        load_meta(&a);
        for (k = 0; k < a.nchunks; k++)
            get_chunk(&a, k, before[k]);
        memset(add, '#', n);
        add[n] = '\0';
        memmove(want + pos + n, want + pos, size - pos);
        memcpy(want + pos, add, n);

        snprintf(label, sizeof label, "insert %s: content matches", t[i].name);
        CHECK(write_to_file(ALICE, APASS, F, (int)pos, add) == 1 && content_is(want, size + n),
              label);
        snprintf(label, sizeof label, "insert %s: chain valid, integrity OK", t[i].name);
        CHECK(chain_ok(size + n) && both(1), label);

        load_meta(&b);
        MUST(b.nchunks >= a.nchunks);
        for (k = 0; k < a.nchunks; k++) {
            get_chunk(&b, k, now);
            names = names && strcmp(a.chunks[k].name, b.chunks[k].name) == 0 &&
                    memcmp(a.chunks[k].key, b.chunks[k].key, SEFS_KEY_LEN) == 0;
            if (k < pos / CS)
                same = same && memcmp(before[k], now, RAW) == 0 &&
                       memcmp(a.chunks[k].hmac, b.chunks[k].hmac, SEFS_DIGEST_LEN) == 0;
            else
                fresh = fresh && memcmp(before[k], now, SEFS_IV_LEN) != 0;
        }
        snprintf(label, sizeof label, "insert %s: %zu earlier chunk(s) byte-identical", t[i].name,
                 pos / CS);
        CHECK(same, label);
        snprintf(label, sizeof label, "insert %s: names/keys reused, new IVs after", t[i].name);
        CHECK(names && fresh, label);
        sefs_meta_free(&a);
        sefs_meta_free(&b);
    }
    teardown();
}

static void test_read(void)
{
    char buf[5000], path[64];
    sefs_meta m;

    printf("Read\n");
    setup();
    make_file(buf, 5000);
    CHECK(reads(1000, 100, buf + 1000, 100),   "read across one boundary");
    CHECK(reads(500, 3500, buf + 500, 3500),   "read across several boundaries");
    CHECK(reads(1024, 1024, buf + 1024, 1024), "read exactly one middle chunk");
    CHECK(reads(1023, 2, buf + 1023, 2),       "read 2 bytes around a boundary");
    CHECK(reads(4990, 10, buf + 4990, 10),     "read the last 10 bytes");
    CHECK(reads(4990, 500, buf + 4990, 10),    "length past the end is shortened");
    CHECK(reads(0, INT_MAX, buf, 5000),        "huge length returns the whole file");
    CHECK(reads(5000, 10, "", 0),              "position == size gives empty string");
    CHECK(reads(100, 0, "", 0),                "length 0 gives empty string");
    CHECK(read_fails(5001, 1),                 "position > size -> NULL");
    CHECK(read_fails(-1, 5) && read_fails(0, -1), "negative position or length -> NULL");

    load_meta(&m);
    chunk_path(&m, 2, path);                     /* bytes 2048 .. 3071 */
    flip_byte(path, 100);
    CHECK(reads(0, 2048, buf, 2048) && reads(3072, 1928, buf + 3072, 1928),
          "chunk 2 damaged: reads that do not need it still work");
    CHECK(read_fails(2047, 2) && read_fails(3071, 1) && read_fails(0, 5000),
          "chunk 2 damaged: reads that overlap it are refused");
    CHECK(decrypt_file(ALICE, APASS, F, "out.bin") == -1 && !exists("out.bin"),
          "chunk 2 damaged: decrypt_file refuses and writes nothing");
    CHECK(write_to_file(ALICE, APASS, F, 0, "x") == -1, "chunk 2 damaged: cannot shift it");
    sefs_meta_free(&m);
    teardown();
}

static void test_tamper(void)
{
    char buf[4500], c1[64], c2[64];
    unsigned char raw[RAW], bad[RAW];
    sefs_meta m;

    printf("Tampering (file_integrity_check and system_health_check both checked)\n");
    setup();
    make_file(buf, 4500);
    load_meta(&m);
    chunk_path(&m, 1, c1);
    chunk_path(&m, 2, c2);
    CHECK(both(1), "untouched store passes");

    flip_byte(c2, 500);
    CHECK(both(-1), "one byte changed in a middle chunk detected");
    flip_byte(c2, 500);

    MUST(rename(c1, "tmp") == 0 && rename(c2, c1) == 0 && rename("tmp", c2) == 0);
    CHECK(both(-1), "two swapped chunk files detected");
    MUST(rename(c1, "tmp") == 0 && rename(c2, c1) == 0 && rename("tmp", c2) == 0);

    get_chunk(&m, 1, raw);
    memcpy(bad, raw, RAW);
    memcpy(bad + SEFS_IV_LEN, m.chunks[3].name, SEFS_CHUNK_NAME_MAX);
    put(c1, bad, RAW);
    CHECK(both(-1), "edited next pointer detected");
    put(c1, raw, RAW);

    MUST(rename(c2, "tmp") == 0);
    CHECK(both(-1), "deleted middle chunk detected");
    MUST(rename("tmp", c2) == 0);

    put(c2, raw, RAW - 1);
    CHECK(both(-1), "shortened chunk file detected");
    MUST(unlink(c2) == 0);
    sefs_meta_free(&m);

    make_file(buf, 4500);                        /* the owner can repair by storing it again */
    CHECK(both(1) && content_is(buf, 4500), "encrypting the file again repairs it");
    flip_byte(FMETA, 300);
    CHECK(both(-1), "edited meta detected");
    flip_byte(FMETA, 300);
    CHECK(both(1), "restored store passes again");
    teardown();
}

/* All HMACs and digests are correct here, so only the structure checks can notice. */
static void test_forged(void)
{
    char buf[4500], *text, *s, name3[SEFS_CHUNK_NAME_MAX + 1];
    size_t len;
    sefs_meta m;

    printf("Wrong structure with correct HMACs and digests\n");
    setup();
    make_file(buf, 4500);
    load_meta(&m);
    forge_chunk(&m, 1, m.chunks[2].name, CS);
    CHECK(both(1), "control: re-signing the same values still passes");
    forge_chunk(&m, 1, m.chunks[3].name, CS);
    CHECK(both(-1), "next pointer that skips a chunk detected");
    forge_chunk(&m, 1, "NULL", CS);
    CHECK(both(-1), "chain that ends too early detected");
    forge_chunk(&m, 1, m.chunks[2].name, CS - 1);
    CHECK(both(-1), "non-last chunk that is not full detected");
    forge_chunk(&m, 1, m.chunks[2].name, CS);
    snprintf(name3, sizeof name3, "%s", m.chunks[3].name);
    forge_chunk(&m, 4, name3, 4500 - 4 * CS);
    CHECK(both(-1), "last chunk whose next is not NULL detected");
    forge_chunk(&m, 4, "NULL", 4500 - 4 * CS);
    m.size = 4501;
    forge_chunk(&m, 4, "NULL", 4500 - 4 * CS);
    CHECK(both(-1), "chunk sizes that do not add up to the file size detected");
    m.size = 4500;
    forge_chunk(&m, 4, "NULL", 4500 - 4 * CS);
    CHECK(both(1), "correct values pass again");
    sefs_meta_free(&m);

    text = meta_text(&len);
    s = strstr(text, "size=4500");
    MUST(s != NULL);
    s[5] = '9';
    forge_meta(text, len);
    CHECK(both(-1), "chunk count that does not fit the file size detected");
    s[5] = '4';
    forge_meta(text, len);
    CHECK(both(1), "original meta passes again");
    free(text);
    teardown();
}

static void test_delete(void)
{
    char buf[5000], list[4096];
    int n, chunks;
    long len;

    printf("Delete\n");
    setup();
    MUST(create_file(ALICE, APASS, "stay.txt") == 1);
    n = store_files(&chunks);
    make_file(buf, 5000);
    MUST(store_files(&chunks) == n + 6 && chunks == 5);
    CHECK(delete_file(ALICE, APASS, F) == 1, "delete a 5-chunk file");
    CHECK(chunk_files() == 0 && !exists(FMETA) && store_files(&chunks) == n,
          "every chunk file and the meta file are gone");
    len = get("st/sefs.list", list, sizeof list - 1);
    MUST(len > 0);
    list[len] = '\0';
    CHECK(strstr(list, F) == NULL && strstr(list, "stay.txt") != NULL, "only its list entry is gone");
    CHECK(system_health_check() == 1 && file_size(ALICE, APASS, F) == -1, "store healthy");
    teardown();
}

/* All 8 user functions must refuse these credentials on alice's 5-chunk file. */
static void expect_denied(const char *u, const char *p, const char *who)
{
    char label[96];
    char *s;
#define DENY(expr, fn) do { snprintf(label, sizeof label, "%s: %s rejected", who, fn); \
                            CHECK(expr, label); } while (0)
    DENY(create_file(u, p, F) == -1,                      "create_file");
    DENY(encrypt_file(u, p, F) == -1,                     "encrypt_file");
    DENY(decrypt_file(u, p, F, "stolen") == -1 && !exists("stolen"), "decrypt_file");
    s = read_from_file(u, p, F, 1000, 2000);
    DENY(s == NULL,                                       "read_from_file");
    free(s);
    DENY(write_to_file(u, p, F, 1500, "x") == -1,         "write_to_file");
    DENY(file_size(u, p, F) == -1,                        "file_size");
    DENY(file_integrity_check(u, p, F) == -1,             "file_integrity_check");
    DENY(delete_file(u, p, F) == -1,                      "delete_file");
#undef DENY
}

static void test_access(void)
{
    char buf[5000];

    printf("Access control on a multi-chunk file\n");
    setup();
    make_file(buf, 5000);
    put(F, "overwritten", 11);                   /* what an intruder would try to store */
    expect_denied(ALICE, "Wrong#Pass12", "wrong password");
    expect_denied("nobody99", APASS, "unknown user");
    expect_denied(BOB, BPASS, "non-owner");
    CHECK(content_is(buf, 5000) && chain_ok(5000) && both(1), "file unchanged after all attempts");
    teardown();
}

/* Number of store files that contain needle; *scanned counts the files looked at. */
static int store_hits(const char *needle, int *scanned)
{
    DIR *d = opendir("st");
    struct dirent *e;
    unsigned char buf[16384];
    char path[1024];
    size_t nl = strlen(needle), i;
    int hits = 0;

    MUST(d != NULL);
    *scanned = 0;
    while ((e = readdir(d)) != NULL) {
        long n;
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        snprintf(path, sizeof path, "st/%s", e->d_name);
        n = get(path, buf, sizeof buf);
        MUST(n >= 0 && n < (long)sizeof buf);
        (*scanned)++;
        for (i = 0; i + nl <= (size_t)n; i++)
            if (memcmp(buf + i, needle, nl) == 0) { hits++; break; }
    }
    closedir(d);
    return hits;
}

static void test_no_plaintext(void)
{
    char buf[5000];
    size_t i;
    int scanned = 0;

    printf("No plaintext in the store\n");
    setup();
    for (i = 0; i < sizeof buf; i++)             /* the marker is in every chunk */
        buf[i] = "SECRETMARK"[i % 10];
    put(F, buf, sizeof buf);
    MUST(encrypt_file(ALICE, APASS, F) == 1);
    CHECK(store_hits("SECRETMARK", &scanned) == 0, "content not visible after encrypt");
    MUST(write_to_file(ALICE, APASS, F, 1500, "INSERTEDMARK") == 1);
    MUST(write_to_file(ALICE, APASS, F, 5012, "APPENDEDMARK") == 1);
    CHECK(store_hits("SECRETMARK", &scanned) == 0 && store_hits("INSERTEDMARK", &scanned) == 0 &&
          store_hits("APPENDEDMARK", &scanned) == 0, "content not visible after insert and append");
    CHECK(store_hits("owner=", &scanned) == 0 && store_hits(APASS, &scanned) == 0,
          "meta text and password not visible");
    CHECK(scanned == 9, "scanned all 9 files: passwd, key, list, meta, 5 chunks (no temp files)");
    teardown();
}

/* write_to_file while no file may grow beyond `limit` bytes: larger files fail to save. */
static int limited_write(int pos, const char *s, rlim_t limit)
{
    struct rlimit old, low;
    int rc;
    fflush(stdout);                              /* the limit applies to stdout as well */
    MUST(getrlimit(RLIMIT_FSIZE, &old) == 0);
    low = old;
    low.rlim_cur = limit;
    MUST(signal(SIGXFSZ, SIG_IGN) != SIG_ERR && setrlimit(RLIMIT_FSIZE, &low) == 0);
    rc = write_to_file(ALICE, APASS, F, pos, s);
    MUST(setrlimit(RLIMIT_FSIZE, &old) == 0 && signal(SIGXFSZ, SIG_DFL) != SIG_ERR);
    return rc;
}

static void test_rollback(void)
{
    char buf[20000], add[2001], name[SEFS_FILENAME_MAX + 1];
    int i, n, chunks;
    struct stat st;

    printf("A write that fails half-way is undone\n");
    setup();
    memset(add, 'Y', sizeof add);
    add[2000] = '\0';
    make_file(buf, 20000);
    n = store_files(&chunks);
    MUST(stat(FMETA, &st) == 0 && st.st_size > 2000);   /* chunks (1065) fit, the meta does not */
    CHECK(limited_write(1500, add, 2000) == -1, "meta cannot be saved -> -1");
    CHECK(content_is(buf, 20000) && chain_ok(20000) && both(1) && store_files(&chunks) == n,
          "old content, chain and file set restored");

    make_file(buf, 4500);                        /* small meta, then make sefs.list large */
    for (i = 0; i < 20; i++) {
        snprintf(name, sizeof name, "a-long-file-name-that-makes-sefs-list-grow-faster-%02d", i);
        MUST(create_file(ALICE, APASS, name) == 1);
    }
    n = store_files(&chunks);
    MUST(stat("st/sefs.list", &st) == 0 && st.st_size > 2000);
    CHECK(limited_write(1500, add, 2000) == -1, "sefs.list cannot be saved -> -1");
    CHECK(content_is(buf, 4500) && chain_ok(4500) && both(1) && store_files(&chunks) == n,
          "old content, chain, meta and file set restored");
    CHECK(write_to_file(ALICE, APASS, F, 1500, add) == 1 && both(1),
          "the same write succeeds without the limit");
    teardown();
}

int main(void)
{
    MUST(getcwd(root, sizeof root) != NULL);
    snprintf(keygen, sizeof keygen, "%s/build/sefs_keygen", root);
    MUST(access(keygen, X_OK) == 0);

    test_round_trip();
    test_replace_and_cap();
    test_append();
    test_insert();
    test_read();
    test_tamper();
    test_forged();
    test_delete();
    test_access();
    test_no_plaintext();
    test_rollback();
    printf("\n%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
