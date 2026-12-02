/*
 * test_fs.c - tests for SEFS Part 2 (simplified SEFS, one chunk per file).
 * Run from the project root with:  make test      (and  make valgrind)
 *
 * Every test starts with setup(): a new temporary directory containing an empty store.
 * The test works inside that directory, and teardown() removes it.
 */
#define _XOPEN_SOURCE 700

#include "sefs_auth.h"
#include "sefs_format.h"
#include "sefs_fs.h"

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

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

static char root[PATH_MAX];          /* project root */
static char keygen[PATH_MAX + 32];   /* absolute path of build/sefs_keygen */
static char work[64];                /* this test's temporary directory */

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

/* New directory, current directory moved there, SEFS_STORE set, but no store yet. */
static void setup_bare(void)
{
    char store[128];
    snprintf(work, sizeof work, "/tmp/sefs_test_fs_XXXXXX");
    MUST(mkdtemp(work) != NULL);
    MUST(chdir(work) == 0);
    snprintf(store, sizeof store, "%s/st", work);
    MUST(setenv("SEFS_STORE", store, 1) == 0);
}

static void setup(void)
{
    setup_bare();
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

/* Returns the number of bytes read, or -1 if the file cannot be opened. */
static long get(const char *path, unsigned char *buf, size_t cap)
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

/* Finds the chunk files in the store (20-character names); path gets the last one. */
static int find_chunks(char *path, size_t cap)
{
    DIR *d = opendir("st");
    struct dirent *e;
    int n = 0;
    MUST(d != NULL);
    while ((e = readdir(d)) != NULL)
        if (strlen(e->d_name) == SEFS_CHUNK_NAME_MAX && sefs_chunk_name_ok(e->d_name)) {
            snprintf(path, cap, "st/%s", e->d_name);
            n++;
        }
    closedir(d);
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

static int bytes_contain(const unsigned char *h, size_t hl, const char *needle)
{
    size_t nl = strlen(needle), i;
    for (i = 0; i + nl <= hl; i++)
        if (memcmp(h + i, needle, nl) == 0) return 1;
    return 0;
}

/* Number of store files containing needle; *scanned counts the files looked at. */
static int store_hits(const char *needle, int *scanned)
{
    DIR *d = opendir("st");
    struct dirent *e;
    unsigned char buf[16384];
    char path[1024];
    int hits = 0;
    MUST(d != NULL);
    *scanned = 0;
    while ((e = readdir(d)) != NULL) {
        long n;
        if (e->d_name[0] == '.') continue;
        snprintf(path, sizeof path, "st/%s", e->d_name);
        n = get(path, buf, sizeof buf);
        MUST(n >= 0 && n < (long)sizeof buf);
        (*scanned)++;
        hits += bytes_contain(buf, (size_t)n, needle);
    }
    closedir(d);
    return hits;
}

/* Does alice read exactly `want` from the whole file f? */
static int content_is(const char *f, const char *want)
{
    char *s = read_from_file(ALICE, APASS, f, 0, 4096);
    int ok = s != NULL && strcmp(s, want) == 0;
    free(s);
    return ok;
}

static int reads(const char *f, int pos, int len, const char *want)
{
    char *s = read_from_file(ALICE, APASS, f, pos, len);
    int ok = (want == NULL) ? s == NULL : (s != NULL && strcmp(s, want) == 0);
    free(s);
    return ok;
}

/* ------------------------------------------------------------------ tests */

static void test_format(void)
{
    sefs_chunk c, c2;
    sefs_meta m, m2;
    sefs_chunk_entry e;
    unsigned char raw[SEFS_CHUNK_FILE_LEN], key[16], iv[16], k2[16], iv2[16], mk[32], dg[32], dg2[32];
    unsigned char *text = NULL;
    size_t len = 0, i;
    char name65[66], line[SEFS_LIST_LINE_MAX + 1], fn[SEFS_FILENAME_MAX + 1];

    printf("Formats\n");
    for (i = 0; i < 16; i++) { key[i] = (unsigned char)i; iv[i] = (unsigned char)(100 + i); }
    CHECK(sefs_master_encode(key, iv, mk) == 1 && memcmp(mk, key, 16) == 0 &&
          memcmp(mk + 16, iv, 16) == 0, "master key file = key then IV");
    CHECK(sefs_master_decode(mk, 32, k2, iv2) == 1 && memcmp(k2, key, 16) == 0 &&
          memcmp(iv2, iv, 16) == 0, "master key round trip");
    CHECK(sefs_master_decode(mk, 31, k2, iv2) == -1, "31-byte master key rejected");

    memset(&c, 0, sizeof c);
    memcpy(c.iv, iv, 16);
    strcpy(c.next, "NULL");
    c.size = 0x0102;
    memset(c.ciphertext, 0xAB, sizeof c.ciphertext);
    CHECK(sefs_chunk_encode(&c, raw) == 1 && sizeof raw == 1065 && memcmp(raw, iv, 16) == 0 &&
          memcmp(raw + 16, "NULL\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 21) == 0 &&
          memcmp(raw + 37, "\0\0\1\2", 4) == 0 && raw[41] == 0xAB, "chunk file byte layout");
    CHECK(sefs_chunk_decode(raw, sizeof raw, &c2) == 1 && c2.size == c.size &&
          strcmp(c2.next, "NULL") == 0 && memcmp(c2.ciphertext, c.ciphertext, 1024) == 0,
          "chunk round trip");
    CHECK(sefs_chunk_decode(raw, sizeof raw - 1, &c2) == -1, "short chunk rejected");
    raw[38] = 1;
    CHECK(sefs_chunk_decode(raw, sizeof raw, &c2) == -1, "chunk size > 1024 rejected");

    memset(&m, 0, sizeof m);
    memset(&e, 0x5A, sizeof e);
    strcpy(e.name, "abcdefghij0123456789");
    strcpy(m.owner, ALICE);
    strcpy(m.start, e.name);
    strcpy(m.end, e.name);
    m.nchunks = 1; m.size = 5; m.chunks = &e;
    CHECK(sefs_meta_encode(&m, &text, &len) == 1, "meta encodes");
    MUST(text != NULL);
    CHECK(sefs_meta_decode(text, len, &m2) == 1 && strcmp(m2.owner, ALICE) == 0 &&
          m2.size == 5 && m2.nchunks == 1 && memcmp(m2.chunks[0].key, e.key, 16) == 0 &&
          memcmp(m2.chunks[0].hmac, e.hmac, 32) == 0, "meta round trip");
    sefs_meta_free(&m2);
    CHECK(sefs_meta_decode(text, len - 1, &m2) == -1, "truncated meta rejected");
    free(text);
    CHECK(sefs_meta_decode((const unsigned char *)
          "owner=alice01\nchunks=4000000000\nsize=1\nstart=a\nend=a\n", 53, &m2) == -1,
          "absurd chunk count rejected");

    memset(dg, 0xCD, sizeof dg);
    CHECK(sefs_list_format_line("a.txt", dg, line, sizeof line) == 1 &&
          strncmp(line, "a.txt:cdcd", 10) == 0 && strlen(line) == 5 + 1 + 64 + 1,
          "list line = name:64 hex + LF");
    CHECK(sefs_list_parse_line(line, fn, dg2) == 1 && strcmp(fn, "a.txt") == 0 &&
          memcmp(dg, dg2, 32) == 0, "list line round trip");
    CHECK(sefs_list_parse_line("a.txt:1234\n", fn, dg2) == -1, "bad list line rejected");
    memset(name65, 'a', 65);
    name65[65] = '\0';
    CHECK(sefs_filename_ok(name65 + 1),  "filename length 64 accepted");
    CHECK(!sefs_filename_ok(name65),     "filename length 65 rejected");
    CHECK(sefs_filename_ok("My_file-1.txt"), "filename with . _ - accepted");
    CHECK(!sefs_filename_ok("") && !sefs_filename_ok(NULL) && !sefs_filename_ok(".") &&
          !sefs_filename_ok("..") && !sefs_filename_ok("a/b") && !sefs_filename_ok("../x") &&
          !sefs_filename_ok("a b") && !sefs_filename_ok("a:b"), "bad filenames rejected");
}

static void test_keygen(void)
{
    unsigned char a[64], b[64];
    struct stat st;

    printf("Key generator\n");
    setup_bare();
    CHECK(run_keygen() == 0, "keygen creates store and master.key");
    CHECK(stat("st/master.key", &st) == 0 && st.st_size == 32 && (st.st_mode & 0777) == 0600,
          "master.key is 32 bytes, mode 0600");
    MUST(get("st/master.key", a, sizeof a) == 32);
    CHECK(run_keygen() != 0, "keygen refuses to overwrite");
    CHECK(get("st/master.key", b, sizeof b) == 32 && memcmp(a, b, 32) == 0,
          "existing key unchanged");
    MUST(unlink("st/master.key") == 0);
    MUST(run_keygen() == 0);
    CHECK(get("st/master.key", b, sizeof b) == 32 && memcmp(a, b, 32) != 0,
          "a second key is different");
    teardown();
}

static void test_create(void)
{
    char path[64];

    printf("Create\n");
    setup();
    CHECK(create_file(ALICE, APASS, "empty.txt") == 1,     "create empty file");
    CHECK(file_size(ALICE, APASS, "empty.txt") == 0,       "size is 0");
    CHECK(content_is("empty.txt", ""),                     "content is empty");
    CHECK(exists("st/empty.txt.meta") && find_chunks(path, sizeof path) == 0,
          "meta exists, no chunk");
    CHECK(file_integrity_check(ALICE, APASS, "empty.txt") == 1, "integrity OK");
    CHECK(create_file(ALICE, APASS, "empty.txt") == -1,    "duplicate create rejected");
    CHECK(create_file(ALICE, APASS, "../evil") == -1 && create_file(ALICE, APASS, "..") == -1 &&
          create_file(ALICE, APASS, NULL) == -1,           "bad filename rejected");
    CHECK(file_size(ALICE, APASS, "nofile") == -1,         "missing file -> -1");
    MUST(unlink("st/master.key") == 0);
    CHECK(create_file(ALICE, APASS, "nokey.txt") == -1,    "no master key -> -1");
    teardown();
}

static void test_round_trip(void)
{
    static const size_t sizes[] = {0, 1, 1023, 1024};
    unsigned char in[1025], out[2048];
    char label[80], path[64];
    size_t i;

    printf("Encrypt / decrypt round trip\n");
    setup();
    for (i = 0; i < sizeof in; i++)
        in[i] = (unsigned char)(i * 7 + 3);      /* all byte values, zeros included */
    for (i = 0; i < 4; i++) {
        put("data.bin", in, sizes[i]);
        snprintf(label, sizeof label, "%zu bytes: encrypt", sizes[i]);
        CHECK(encrypt_file(ALICE, APASS, "data.bin") == 1, label);
        snprintf(label, sizeof label, "%zu bytes: decrypted file identical", sizes[i]);
        CHECK(decrypt_file(ALICE, APASS, "data.bin", "out.bin") == 1 &&
              get("out.bin", out, sizeof out) == (long)sizes[i] &&
              memcmp(in, out, sizes[i]) == 0, label);
        snprintf(label, sizeof label, "%zu bytes: integrity and size OK", sizes[i]);
        CHECK(file_integrity_check(ALICE, APASS, "data.bin") == 1 &&
              file_size(ALICE, APASS, "data.bin") == (int)sizes[i], label);
        snprintf(label, sizeof label, "%zu bytes: %d chunk(s)", sizes[i], sizes[i] > 0);
        CHECK(find_chunks(path, sizeof path) == (sizes[i] > 0), label);
        CHECK(delete_file(ALICE, APASS, "data.bin") == 1, "delete before next size");
    }
    put("big.bin", in, 1025);
    CHECK(encrypt_file(ALICE, APASS, "big.bin") == 1,   "1025 bytes accepted (Part 3)");
    CHECK(file_size(ALICE, APASS, "big.bin") == 1025 && find_chunks(path, sizeof path) == 2,
          "1025 bytes stored in two chunks (Part 3)");
    MUST(delete_file(ALICE, APASS, "big.bin") == 1);
    CHECK(encrypt_file(ALICE, APASS, "missing.bin") == -1, "missing plaintext file rejected");

    put("data.bin", "first version", 13);
    MUST(encrypt_file(ALICE, APASS, "data.bin") == 1);
    put("data.bin", "second", 6);
    CHECK(encrypt_file(ALICE, APASS, "data.bin") == 1 && content_is("data.bin", "second") &&
          find_chunks(path, sizeof path) == 1, "owner can replace the content");
    put("data.bin", "", 0);
    CHECK(encrypt_file(ALICE, APASS, "data.bin") == 1 && content_is("data.bin", "") &&
          find_chunks(path, sizeof path) == 0 && system_health_check() == 1,
          "replacing with nothing removes the chunk");
    CHECK(decrypt_file(ALICE, APASS, "data.bin", "st/passwd") == -1 &&
          match_user(ALICE, APASS, "st/passwd") == 1, "output into the store refused");
    CHECK(decrypt_file(ALICE, APASS, "data.bin", "nodir/out") == -1, "bad output path rejected");
    teardown();
}

static void test_read(void)
{
    printf("Read\n");
    setup();
    put("r.txt", "Hello World", 11);
    MUST(encrypt_file(ALICE, APASS, "r.txt") == 1);
    CHECK(reads("r.txt", 0, 5, "Hello"),         "read at start");
    CHECK(reads("r.txt", 3, 5, "lo Wo"),         "read in the middle");
    CHECK(reads("r.txt", 6, 5, "World"),         "read at end");
    CHECK(reads("r.txt", 6, 500, "World"),       "length past the end is shortened");
    CHECK(reads("r.txt", 11, 5, ""),             "position == size gives empty string");
    CHECK(reads("r.txt", 12, 1, NULL),           "position > size -> NULL");
    CHECK(reads("r.txt", -1, 5, NULL),           "negative position -> NULL");
    CHECK(reads("r.txt", 0, -1, NULL),           "negative length -> NULL");
    CHECK(reads("nofile", 0, 1, NULL),           "missing file -> NULL");
    teardown();
}

static void test_write(void)
{
    char chunk1[64], chunk2[64], big[1025];
    unsigned char a[2048], b[2048];

    printf("Write\n");
    setup();
    MUST(create_file(ALICE, APASS, "w.txt") == 1);
    CHECK(write_to_file(ALICE, APASS, "w.txt", 0, "Hello") == 1 && content_is("w.txt", "Hello"),
          "write into empty file");
    CHECK(find_chunks(chunk1, sizeof chunk1) == 1, "one chunk");
    MUST(get(chunk1, a, sizeof a) == SEFS_CHUNK_FILE_LEN);
    CHECK(write_to_file(ALICE, APASS, "w.txt", 5, " World") == 1 &&
          content_is("w.txt", "Hello World"), "append");
    CHECK(find_chunks(chunk2, sizeof chunk2) == 1 && strcmp(chunk1, chunk2) == 0,
          "append reuses the same chunk");
    MUST(get(chunk2, b, sizeof b) == SEFS_CHUNK_FILE_LEN);
    CHECK(memcmp(a, b, SEFS_IV_LEN) != 0, "new IV after the write");
    CHECK(write_to_file(ALICE, APASS, "w.txt", 5, ", big") == 1 &&
          content_is("w.txt", "Hello, big World"), "insert in the middle shifts the rest");
    CHECK(write_to_file(ALICE, APASS, "w.txt", 0, ">> ") == 1 &&
          content_is("w.txt", ">> Hello, big World"), "insert at the start");
    CHECK(file_size(ALICE, APASS, "w.txt") == 19, "file_size after writes");
    CHECK(write_to_file(ALICE, APASS, "w.txt", 20, "x") == -1, "write past end rejected");
    CHECK(write_to_file(ALICE, APASS, "w.txt", -1, "x") == -1, "negative position rejected");
    CHECK(write_to_file(ALICE, APASS, "w.txt", 0, NULL) == -1, "NULL content rejected");
    memset(big, 'z', sizeof big);
    big[1024 - 19] = '\0';
    CHECK(write_to_file(ALICE, APASS, "w.txt", 19, big) == 1 &&
          file_size(ALICE, APASS, "w.txt") == 1024, "growing to exactly 1024 works");
    CHECK(write_to_file(ALICE, APASS, "w.txt", 1024, "z") == 1 &&
          file_size(ALICE, APASS, "w.txt") == 1025 && find_chunks(chunk1, sizeof chunk1) == 2,
          "growing to 1025 adds a second chunk (Part 3)");
    CHECK(file_integrity_check(ALICE, APASS, "w.txt") == 1 && system_health_check() == 1,
          "integrity and health OK after writes");
    teardown();
}

/* All 8 user functions must refuse these credentials on alice's file s.txt. */
static void expect_denied(const char *u, const char *p, const char *who)
{
    char label[96];
    char *s;
#define DENY(expr, fn) do { snprintf(label, sizeof label, "%s: %s rejected", who, fn); \
                            CHECK(expr, label); } while (0)
    DENY(create_file(u, p, "s.txt") == -1,                "create_file");
    DENY(encrypt_file(u, p, "s.txt") == -1,               "encrypt_file");
    DENY(decrypt_file(u, p, "s.txt", "stolen") == -1 && !exists("stolen"), "decrypt_file");
    s = read_from_file(u, p, "s.txt", 0, 5);
    DENY(s == NULL,                                       "read_from_file");
    free(s);
    DENY(write_to_file(u, p, "s.txt", 0, "x") == -1,      "write_to_file");
    DENY(file_size(u, p, "s.txt") == -1,                  "file_size");
    DENY(file_integrity_check(u, p, "s.txt") == -1,       "file_integrity_check");
    DENY(delete_file(u, p, "s.txt") == -1,                "delete_file");
#undef DENY
}

static void test_access(void)
{
    printf("Access control\n");
    setup();
    put("s.txt", "secret", 6);
    MUST(encrypt_file(ALICE, APASS, "s.txt") == 1);
    put("s.txt", "overwritten", 11);             /* what an intruder would try to store */
    expect_denied(ALICE, "Wrong#Pass12", "wrong password");
    expect_denied("nobody99", APASS, "unknown user");
    expect_denied(BOB, BPASS, "non-owner");
    expect_denied(NULL, NULL, "NULL credentials");
    /* the name s.txt is taken, so also try credentials on a free name */
    CHECK(create_file(ALICE, "Wrong#Pass12", "new.txt") == -1 &&
          create_file("nobody99", APASS, "new.txt") == -1 && !exists("st/new.txt.meta"),
          "bad login cannot create a new file");
    CHECK(content_is("s.txt", "secret"), "file unchanged after all attempts");
    CHECK(create_file(BOB, BPASS, "bob.txt") == 1 && file_size(BOB, BPASS, "bob.txt") == 0,
          "other user can use own files");
    teardown();
}

static void test_tamper(void)
{
    /* one offset in each field: IV, next name, size, ciphertext, padding */
    static const long offsets[] = {0, 17, 40, 41, 1064};
    char chunk[64], label[80];
    size_t i;

    printf("Tampering\n");
    setup();
    put("t.txt", "tamper me", 9);
    MUST(encrypt_file(ALICE, APASS, "t.txt") == 1);
    MUST(create_file(ALICE, APASS, "ok.txt") == 1);
    MUST(find_chunks(chunk, sizeof chunk) == 1);
    CHECK(file_integrity_check(ALICE, APASS, "t.txt") == 1 && system_health_check() == 1,
          "untouched store passes");
    for (i = 0; i < 5; i++) {
        flip_byte(chunk, offsets[i]);
        snprintf(label, sizeof label, "chunk byte %ld changed -> integrity fails", offsets[i]);
        CHECK(file_integrity_check(ALICE, APASS, "t.txt") == -1, label);
        flip_byte(chunk, offsets[i]);
    }
    CHECK(file_integrity_check(ALICE, APASS, "t.txt") == 1, "restored chunk passes again");

    flip_byte(chunk, 41);
    CHECK(reads("t.txt", 0, 5, NULL), "tampered content is never returned");
    CHECK(write_to_file(ALICE, APASS, "t.txt", 0, "x") == -1, "cannot write over tampering");
    CHECK(system_health_check() == -1, "health check fails on tampered chunk");
    CHECK(file_integrity_check(ALICE, APASS, "ok.txt") == 1, "other file still passes");
    flip_byte(chunk, 41);

    flip_byte("st/t.txt.meta", 3);
    CHECK(file_integrity_check(ALICE, APASS, "t.txt") == -1, "meta changed -> integrity fails");
    CHECK(system_health_check() == -1, "health check fails on tampered meta");
    flip_byte("st/t.txt.meta", 3);
    CHECK(system_health_check() == 1, "restored store passes again");
    teardown();
}

static void test_health(void)
{
    char chunk[64];

    printf("Health check\n");
    setup();
    CHECK(system_health_check() == 1, "new store with no files is healthy");
    put("h.txt", "health", 6);
    MUST(encrypt_file(ALICE, APASS, "h.txt") == 1);
    CHECK(system_health_check() == 1, "healthy with one file");
    MUST(rename("st/sefs.list", "list.bak") == 0);
    CHECK(system_health_check() == -1, "missing sefs.list detected");
    CHECK(create_file(BOB, BPASS, "h.txt") == -1, "lost list entry does not free the name");
    MUST(rename("list.bak", "st/sefs.list") == 0);
    MUST(find_chunks(chunk, sizeof chunk) == 1 && unlink(chunk) == 0);
    CHECK(system_health_check() == -1, "deleted chunk -> health check fails");
    CHECK(delete_file(ALICE, APASS, "h.txt") == 1 && system_health_check() == 1,
          "owner can delete the broken file; store healthy again");
    MUST(unlink("st/master.key") == 0);
    CHECK(system_health_check() == -1, "missing master key detected");
    teardown();
}

static void test_delete(void)
{
    char chunk[64];
    int scanned;

    printf("Delete\n");
    setup();
    put("gone.txt", "delete me", 9);
    MUST(encrypt_file(ALICE, APASS, "gone.txt") == 1);
    MUST(create_file(ALICE, APASS, "stay.txt") == 1);
    MUST(store_hits("gone.txt", &scanned) == 1);  /* its sefs.list entry */
    CHECK(delete_file(ALICE, APASS, "gone.txt") == 1, "delete_file");
    CHECK(!exists("st/gone.txt.meta"),                "meta removed");
    CHECK(find_chunks(chunk, sizeof chunk) == 0,      "chunk removed");
    CHECK(store_hits("gone.txt", &scanned) == 0,      "list entry removed");
    CHECK(file_size(ALICE, APASS, "stay.txt") == 0 && system_health_check() == 1,
          "other file untouched, store healthy");
    CHECK(delete_file(ALICE, APASS, "gone.txt") == -1, "deleting twice fails");
    CHECK(create_file(BOB, BPASS, "gone.txt") == 1,    "name can be used again");
    teardown();
}

static void test_no_plaintext(void)
{
    int scanned = 0;

    printf("No plaintext in the store\n");
    setup();
    put("p.txt", "TOPSECRETMARKER in a file", 25);
    MUST(encrypt_file(ALICE, APASS, "p.txt") == 1);
    MUST(write_to_file(ALICE, APASS, "p.txt", 25, " SECONDMARKER") == 1);
    MUST(content_is("p.txt", "TOPSECRETMARKER in a file SECONDMARKER"));
    CHECK(store_hits("TOPSECRETMARKER", &scanned) == 0, "encrypted content not visible");
    CHECK(store_hits("SECONDMARKER", &scanned) == 0,    "written content not visible");
    CHECK(store_hits("owner=", &scanned) == 0,          "meta text not visible");
    CHECK(store_hits(APASS, &scanned) == 0,             "password not visible");
    CHECK(scanned == 5, "scanned all 5 files: passwd, key, list, meta, chunk (no temp files)");
    teardown();
}

int main(void)
{
    MUST(getcwd(root, sizeof root) != NULL);
    snprintf(keygen, sizeof keygen, "%s/build/sefs_keygen", root);
    MUST(access(keygen, X_OK) == 0);

    test_format();
    test_keygen();
    test_create();
    test_round_trip();
    test_read();
    test_write();
    test_access();
    test_tamper();
    test_health();
    test_delete();
    test_no_plaintext();
    printf("\n%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
