/*
 * test_log.c - tests for Phase 7: metadata-only event logging (src/sefs_log.c).
 * Run from the project root with:  make test      (and  make valgrind)
 *
 * Every test starts with setup(): a new temporary directory with a store, two users and a log
 * path ev.csv outside the store. The overhead benchmark at the end prints measured times; it does
 * not pass or fail. SEFS_LOG_BENCH_N sets its number of writes (default 1000).
 */
#define _XOPEN_SOURCE 700

#include "sefs_auth.h"
#include "sefs_format.h"
#include "sefs_fs.h"
#include "sefs_log.h"

#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int passed = 0, failed = 0;

#define CHECK(cond, name) do {                                   \
        if (cond) { passed++; printf("  PASS  %s\n", name); }    \
        else      { failed++; printf("  FAIL  %s  (line %d)\n", name, __LINE__); } \
    } while (0)

#define MUST(cond) do {                                          \
        if (!(cond)) { printf("SETUP FAILED: %s (line %d)\n", #cond, __LINE__); exit(2); } \
    } while (0)

#define ALICE  "alice01"
#define APASS  "Alice#Pass12"
#define BOB    "bobby01"
#define BPASS  "Bobby#Pass12"
#define WRONG  "Wrong#Pass99"
#define FNAME  "report2026.txt"                  /* distinctive: must never appear in the log */
#define SECRET "TopSecretPlainText42"            /* plaintext marker: must never appear */
#define LOG    "ev.csv"
#define NFIELDS 9

static char root[PATH_MAX];
static char keygen[PATH_MAX + 32];
static char work[64];
static char logpath[128];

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

static void put(const char *path, const void *data, size_t len)
{
    FILE *fp = fopen(path, "wb");
    MUST(fp != NULL);
    MUST(fwrite(data, 1, len, fp) == len);
    MUST(fclose(fp) == 0);
}

static int exists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

/* Store with keys and two users, logging OFF, log path prepared but not set. */
static void setup(void)
{
    char store[128];
    snprintf(work, sizeof work, "/tmp/sefs_test_log_XXXXXX");
    MUST(mkdtemp(work) != NULL);
    MUST(chdir(work) == 0);
    snprintf(store, sizeof store, "%s/st", work);
    snprintf(logpath, sizeof logpath, "%s/%s", work, LOG);
    MUST(setenv("SEFS_STORE", store, 1) == 0);
    MUST(unsetenv(SEFS_LOG_ENV) == 0);
    MUST(unsetenv(SEFS_SIM_TIME_ENV) == 0);
    MUST(run_keygen() == 0);
    MUST(register_user(ALICE, APASS, "st/passwd") == 1);
    MUST(register_user(BOB, BPASS, "st/passwd") == 1);
}

/* setup() plus alice's file FNAME holding SECRET, then logging ON. */
static void setup_with_file(void)
{
    setup();
    MUST(create_file(ALICE, APASS, FNAME) == 1);
    MUST(write_to_file(ALICE, APASS, FNAME, 0, SECRET) == 1);
    MUST(setenv(SEFS_LOG_ENV, logpath, 1) == 0);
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
    MUST(unsetenv(SEFS_LOG_ENV) == 0);
    MUST(unsetenv(SEFS_SIM_TIME_ENV) == 0);
    empty_dir("st");
    rmdir("st");
    rmdir("adir");
    empty_dir(".");
    MUST(chdir(root) == 0);
    MUST(rmdir(work) == 0);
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

/* Path of the (only) chunk file in the store. */
static void one_chunk(char *path, size_t cap)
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
    MUST(n == 1);
}

/* Whole log as a NUL-terminated string (caller frees), or NULL if there is no log file. */
static char *slurp(const char *path)
{
    FILE *fp = fopen(path, "rb");
    char *buf;
    long n;
    if (!fp) return NULL;
    MUST(fseek(fp, 0, SEEK_END) == 0 && (n = ftell(fp)) >= 0 && fseek(fp, 0, SEEK_SET) == 0);
    buf = malloc((size_t)n + 1);
    MUST(buf != NULL);
    MUST(fread(buf, 1, (size_t)n, fp) == (size_t)n);
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

/* Number of event lines in the log (the header line is not counted). */
static int count_lines(void)
{
    char *s = slurp(LOG), *q;
    int n = 0;
    if (!s) return 0;
    for (q = s; *q; q++) n += *q == '\n';
    if (strncmp(s, SEFS_LOG_HEADER "\n", sizeof SEFS_LOG_HEADER) == 0) n--;
    free(s);
    return n;
}

/* Copies the last line of the log (without '\n') into out. */
static void last_line(char *out, size_t cap)
{
    char *s = slurp(LOG), *end, *start;
    out[0] = '\0';
    if (!s) return;
    end = s + strlen(s);
    if (end > s && end[-1] == '\n') end--;
    start = end;
    while (start > s && start[-1] != '\n') start--;
    snprintf(out, cap, "%.*s", (int)(end - start), start);
    free(s);
}

/* Splits a CSV line into exactly NFIELDS fields (empty fields allowed). Returns the count. */
static int split(char *line, char *f[NFIELDS])
{
    int n = 0;
    char *p = line;
    for (;;) {
        char *c = strchr(p, ',');
        if (n < NFIELDS) f[n] = p;
        n++;
        if (!c) break;
        *c = '\0';
        p = c + 1;
    }
    return n;
}

/* Fields of the last log line. Static storage, valid until the next call. */
static char lastbuf[512];
static char *F[NFIELDS];
static int last_fields(void)
{
    last_line(lastbuf, sizeof lastbuf);
    return split(lastbuf, F) == NFIELDS;
}

static int is_hex16(const char *s)
{
    int i;
    for (i = 0; i < 16; i++)
        if (!isxdigit((unsigned char)s[i]) || isupper((unsigned char)s[i])) return 0;
    return s[16] == '\0';
}

static char PA[17], PB[17], PF[17];             /* pseudonyms of alice, bob and FNAME */
static void load_pseudonyms(void)
{
    MUST(sefs_log_pseudonym(ALICE, PA) == 1);
    MUST(sefs_log_pseudonym(BOB, PB) == 1);
    MUST(sefs_log_pseudonym(FNAME, PF) == 1);
}

/*
 * Runs an action and checks that it added exactly one log line with the given op and result.
 * rcok: the action's own return-value check (logging must not change it).
 */
static int g_before;
#define EXPECT(action_ok, op, result, name) do {                                  \
        g_before = count_lines();                                                 \
        int ok_ = (action_ok);                                                    \
        int one_ = count_lines() == g_before + 1;                                 \
        int f_ = last_fields();                                                   \
        CHECK(ok_ && one_ && f_ && strcmp(F[2], op) == 0 && strcmp(F[7], result) == 0, name); \
    } while (0)

static int read_is_null(const char *u, const char *p, const char *f, int pos, int len)
{
    char *s = read_from_file(u, p, f, pos, len);
    int r = s == NULL;
    free(s);
    return r;
}

static int read_eq(const char *u, const char *p, const char *f, int pos, int len, const char *want)
{
    char *s = read_from_file(u, p, f, pos, len);
    int r = s != NULL && strcmp(s, want) == 0;
    free(s);
    return r;
}

/* ------------------------------------------------------------------ tests */

static void test_off_by_default(void)
{
    char out[300];
    printf("logging is off by default\n");
    setup();
    put("plain.txt", SECRET, strlen(SECRET));
    CHECK(create_file(ALICE, APASS, FNAME) == 1, "create works with logging off");
    CHECK(write_to_file(ALICE, APASS, FNAME, 0, SECRET) == 1, "write works with logging off");
    CHECK(read_eq(ALICE, APASS, FNAME, 0, 100, SECRET), "read works with logging off");
    CHECK(file_size(ALICE, APASS, FNAME) == (int)strlen(SECRET), "size works with logging off");
    CHECK(file_integrity_check(ALICE, APASS, FNAME) == 1, "check works with logging off");
    CHECK(encrypt_file(ALICE, APASS, "plain.txt") == 1, "encrypt works with logging off");
    snprintf(out, sizeof out, "%s/out.txt", work);
    CHECK(decrypt_file(ALICE, APASS, FNAME, out) == 1, "decrypt works with logging off");
    CHECK(system_health_check() == 1, "health works with logging off");
    CHECK(delete_file(ALICE, APASS, FNAME) == 1, "delete works with logging off");
    CHECK(file_size(ALICE, WRONG, "plain.txt") == -1, "failure works with logging off");
    CHECK(!exists(LOG) && !exists("st/events.csv"), "no log file created when SEFS_EVENT_LOG unset");

    MUST(setenv(SEFS_LOG_ENV, "", 1) == 0);
    CHECK(file_size(ALICE, APASS, "plain.txt") == (int)strlen(SECRET) && !exists(LOG),
          "empty SEFS_EVENT_LOG also means off");
    teardown();
}

static void test_header_mode_format(void)
{
    struct stat st;
    char *s, *nl;
    int i;
    mode_t old;
    printf("header, file mode, line format\n");
    setup_with_file();
    load_pseudonyms();
    old = umask(0);                              /* even with a permissive umask: 0600 */
    CHECK(file_size(ALICE, APASS, FNAME) == (int)strlen(SECRET), "result unchanged with logging on");
    umask(old);
    CHECK(exists(LOG), "log file created when SEFS_EVENT_LOG is set");
    CHECK(stat(LOG, &st) == 0 && (st.st_mode & 0777) == 0600, "log file mode is 0600");
    for (i = 0; i < 5; i++)
        MUST(file_size(ALICE, APASS, FNAME) >= 0);
    s = slurp(LOG);
    MUST(s != NULL);
    nl = strchr(s, '\n');
    CHECK(nl != NULL && (size_t)(nl - s) == strlen(SEFS_LOG_HEADER) &&
          strncmp(s, SEFS_LOG_HEADER, strlen(SEFS_LOG_HEADER)) == 0, "first line is the header");
    CHECK(strstr(nl + 1, "ts,user_pseudo") == NULL, "header written only once");
    CHECK(count_lines() == 6, "one event line per call (6 calls)");
    free(s);

    CHECK(last_fields(), "a line has exactly 9 fields");
    CHECK(strcmp(F[1], PA) == 0 && strcmp(F[3], PF) == 0, "user and file pseudonyms in the line");
    CHECK(strcmp(F[4], "") == 0 && strcmp(F[5], "") == 0, "position/length empty for size");
    CHECK(strcmp(F[6], "0") == 0, "bytes = 0 for size");
    CHECK(strspn(F[8], "0123456789") == strlen(F[8]) && F[8][0] != '\0', "duration_us is an integer");
    teardown();
}

static void test_time(void)
{
    time_t now;
    double ts;
    printf("timestamps\n");
    setup_with_file();
    MUST(setenv(SEFS_SIM_TIME_ENV, "1700000000.5", 1) == 0);
    EXPECT(file_size(ALICE, APASS, FNAME) >= 0, "size", "ok", "logged with SEFS_SIM_TIME");
    CHECK(strcmp(F[0], "1700000000.500") == 0, "SEFS_SIM_TIME used as ts (3 decimals)");
    MUST(setenv(SEFS_SIM_TIME_ENV, "86400", 1) == 0);
    MUST(last_fields() && file_size(ALICE, APASS, FNAME) >= 0 && last_fields());
    CHECK(strcmp(F[0], "86400.000") == 0, "integer SEFS_SIM_TIME gets 3 decimals");
    MUST(setenv(SEFS_SIM_TIME_ENV, "12,evil", 1) == 0);
    now = time(NULL);
    MUST(file_size(ALICE, APASS, FNAME) >= 0 && last_fields());
    ts = atof(F[0]);
    CHECK(ts >= (double)now - 5 && ts <= (double)now + 5 && strchr(F[0], 'e') == NULL,
          "invalid SEFS_SIM_TIME ignored (real clock, no CSV injection)");
    MUST(unsetenv(SEFS_SIM_TIME_ENV) == 0);
    now = time(NULL);
    MUST(file_size(ALICE, APASS, FNAME) >= 0 && last_fields());
    ts = atof(F[0]);
    CHECK(ts >= (double)now - 5 && ts <= (double)now + 5, "real Unix time when unset");
    CHECK(strchr(F[0], '.') != NULL && strlen(strchr(F[0], '.')) == 4, "real ts has 3 decimals");
    teardown();
}

static void test_pseudonyms(void)
{
    char a2[17], x[17], y[17], bad[17];
    printf("pseudonyms\n");
    setup();
    CHECK(sefs_log_pseudonym(ALICE, PA) == 1 && is_hex16(PA), "pseudonym is 16 lowercase hex");
    CHECK(sefs_log_pseudonym(ALICE, a2) == 1 && strcmp(PA, a2) == 0, "same name -> same pseudonym");
    CHECK(sefs_log_pseudonym(BOB, PB) == 1 && strcmp(PA, PB) != 0, "different names differ");
    CHECK(sefs_log_pseudonym("a.txt", x) == 1 && sefs_log_pseudonym("b.txt", y) == 1 &&
          strcmp(x, y) != 0, "different file names differ");
    CHECK(sefs_log_pseudonym("../bad name!", bad) == 1 && is_hex16(bad),
          "invalid names pseudonymised the same way");
    CHECK(sefs_log_pseudonym(NULL, bad) == -1 && strcmp(bad, "-") == 0, "NULL name -> \"-\"");

    /* a different master key gives different pseudonyms: names cannot be guessed without it */
    MUST(unlink("st/master.key") == 0);
    CHECK(sefs_log_pseudonym(ALICE, x) == -1 && strcmp(x, "-") == 0, "no master key -> \"-\"");
    MUST(run_keygen() == 0);
    CHECK(sefs_log_pseudonym(ALICE, x) == 1 && strcmp(x, PA) != 0,
          "pseudonym depends on the master key");
    teardown();
}

static void test_create_delete(void)
{
    printf("create and delete\n");
    setup_with_file();
    load_pseudonyms();
    EXPECT(create_file(ALICE, APASS, "new.txt") == 1, "create", "ok", "create ok");
    CHECK(strcmp(F[1], PA) == 0 && strcmp(F[6], "0") == 0, "create: user pseudonym, bytes 0");
    EXPECT(create_file(ALICE, WRONG, "new2.txt") == -1, "create", "auth_fail", "create wrong password");
    CHECK(strcmp(F[6], "0") == 0, "bytes 0 on failure");
    EXPECT(create_file(BOB, BPASS, FNAME) == -1, "create", "invalid", "create name owned by another user");
    EXPECT(create_file(ALICE, APASS, "../evil") == -1, "create", "invalid", "create invalid filename");
    EXPECT(create_file("nobody99", APASS, "x.txt") == -1, "create", "auth_fail", "create unknown user");
    CHECK(is_hex16(F[1]), "unknown user is pseudonymised too");
    EXPECT(create_file("x", "y", "z") == -1, "create", "auth_fail", "create invalid user name");

    EXPECT(delete_file(ALICE, WRONG, FNAME) == -1, "delete", "auth_fail", "delete wrong password");
    EXPECT(delete_file(BOB, BPASS, FNAME) == -1, "delete", "not_owner", "delete non-owner");
    CHECK(strcmp(F[1], PB) == 0 && strcmp(F[3], PF) == 0, "non-owner line has bob's pseudonym");
    EXPECT(delete_file(ALICE, APASS, "missing.txt") == -1, "delete", "not_found", "delete missing file");
    flip_byte("st/" FNAME ".meta", 3);
    EXPECT(delete_file(ALICE, APASS, FNAME) == -1, "delete", "integrity_fail", "delete tampered meta");
    flip_byte("st/" FNAME ".meta", 3);
    EXPECT(delete_file(ALICE, APASS, FNAME) == 1, "delete", "ok", "delete ok");
    teardown();
}

static void test_encrypt_decrypt(void)
{
    char out[300], chunk[300];
    printf("encrypt and decrypt\n");
    setup_with_file();
    snprintf(out, sizeof out, "%s/out.txt", work);
    put("plain.txt", SECRET "!", strlen(SECRET) + 1);
    put(FNAME, "replacement", 11);              /* a source file with the same name as FNAME */

    EXPECT(encrypt_file(ALICE, APASS, "plain.txt") == 1, "encrypt", "ok", "encrypt ok");
    CHECK(atoi(F[6]) == (int)strlen(SECRET) + 1, "encrypt bytes = source file size");
    EXPECT(encrypt_file(ALICE, WRONG, "plain.txt") == -1, "encrypt", "auth_fail", "encrypt wrong password");
    EXPECT(encrypt_file(BOB, BPASS, FNAME) == -1, "encrypt", "not_owner", "encrypt over another user's file");
    EXPECT(encrypt_file(ALICE, APASS, "ghost.txt") == -1, "encrypt", "not_found", "encrypt missing source");
    flip_byte("st/" FNAME ".meta", 3);
    EXPECT(encrypt_file(ALICE, APASS, FNAME) == -1, "encrypt", "integrity_fail", "encrypt over tampered meta");
    flip_byte("st/" FNAME ".meta", 3);
    EXPECT(encrypt_file(ALICE, APASS, "st/passwd") == -1, "encrypt", "invalid", "encrypt invalid name");

    EXPECT(decrypt_file(ALICE, APASS, FNAME, out) == 1, "decrypt", "ok", "decrypt ok");
    CHECK(atoi(F[6]) == (int)strlen(SECRET), "decrypt bytes = file size");
    EXPECT(decrypt_file(ALICE, WRONG, FNAME, out) == -1, "decrypt", "auth_fail", "decrypt wrong password");
    EXPECT(decrypt_file(BOB, BPASS, FNAME, out) == -1, "decrypt", "not_owner", "decrypt non-owner");
    EXPECT(decrypt_file(ALICE, APASS, "missing.txt", out) == -1, "decrypt", "not_found", "decrypt missing file");
    EXPECT(decrypt_file(ALICE, APASS, FNAME, "st/leak.txt") == -1, "decrypt", "invalid", "decrypt into the store");
    EXPECT(decrypt_file(ALICE, APASS, FNAME, "") == -1, "decrypt", "invalid", "decrypt empty output path");
    flip_byte("st/" FNAME ".meta", 3);
    EXPECT(decrypt_file(ALICE, APASS, FNAME, out) == -1, "decrypt", "integrity_fail", "decrypt tampered meta");
    flip_byte("st/" FNAME ".meta", 3);
    /* plain.txt is a second chunked file now; find FNAME's chunk by tampering only after delete */
    MUST(delete_file(ALICE, APASS, "plain.txt") == 1);
    one_chunk(chunk, sizeof chunk);
    flip_byte(chunk, 41);
    EXPECT(decrypt_file(ALICE, APASS, FNAME, out) == -1, "decrypt", "integrity_fail", "decrypt tampered chunk");
    teardown();
}

static void test_read_write(void)
{
    char chunk[300];
    printf("read and write\n");
    setup_with_file();
    EXPECT(read_eq(ALICE, APASS, FNAME, 0, 100, SECRET), "read", "ok", "read ok");
    EXPECT(read_eq(ALICE, APASS, FNAME, 3, 6, "Secret"), "read", "ok", "read returns the right bytes");
    CHECK(strcmp(F[4], "3") == 0 && strcmp(F[5], "6") == 0 && strcmp(F[6], "6") == 0,
          "read: position 3, length 6, bytes 6");
    EXPECT(read_eq(ALICE, APASS, FNAME, 18, 100, "42"), "read", "ok", "read shortened at the end");
    CHECK(strcmp(F[5], "100") == 0 && strcmp(F[6], "2") == 0, "read: bytes = bytes actually read");
    EXPECT(read_is_null(ALICE, WRONG, FNAME, 0, 5), "read", "auth_fail", "read wrong password");
    CHECK(strcmp(F[6], "0") == 0, "read: bytes 0 on failure");
    EXPECT(read_is_null(BOB, BPASS, FNAME, 0, 5), "read", "not_owner", "read non-owner");
    EXPECT(read_is_null(ALICE, APASS, "missing.txt", 0, 5), "read", "not_found", "read missing file");
    EXPECT(read_is_null(ALICE, APASS, FNAME, 999, 5), "read", "invalid", "read past the end");
    EXPECT(read_is_null(ALICE, APASS, FNAME, -1, 5), "read", "invalid", "read negative position");
    CHECK(strcmp(F[4], "") == 0, "negative position logged as empty");

    EXPECT(write_to_file(ALICE, APASS, FNAME, 0, "Hi") == 1, "write", "ok", "write ok");
    CHECK(strcmp(F[4], "0") == 0 && strcmp(F[5], "2") == 0 && strcmp(F[6], "2") == 0,
          "write: position 0, length 2, bytes 2");
    EXPECT(write_to_file(ALICE, WRONG, FNAME, 0, "x") == -1, "write", "auth_fail", "write wrong password");
    EXPECT(write_to_file(BOB, BPASS, FNAME, 0, "x") == -1, "write", "not_owner", "write non-owner");
    EXPECT(write_to_file(ALICE, APASS, "missing.txt", 0, "x") == -1, "write", "not_found", "write missing file");
    EXPECT(write_to_file(ALICE, APASS, FNAME, 999, "x") == -1, "write", "invalid", "write past the end");
    CHECK(strcmp(F[6], "0") == 0, "write: bytes 0 on failure");
    EXPECT(write_to_file(ALICE, APASS, FNAME, 0, NULL) == -1, "write", "invalid", "write NULL content");

    flip_byte("st/" FNAME ".meta", 3);
    EXPECT(read_is_null(ALICE, APASS, FNAME, 0, 5), "read", "integrity_fail", "read tampered meta");
    EXPECT(write_to_file(ALICE, APASS, FNAME, 0, "x") == -1, "write", "integrity_fail", "write tampered meta");
    flip_byte("st/" FNAME ".meta", 3);
    one_chunk(chunk, sizeof chunk);
    flip_byte(chunk, 41);
    EXPECT(read_is_null(ALICE, APASS, FNAME, 0, 5), "read", "integrity_fail", "read tampered chunk");
    EXPECT(write_to_file(ALICE, APASS, FNAME, 0, "x") == -1, "write", "integrity_fail", "write tampered chunk");
    teardown();
}

static void test_size_check_health(void)
{
    char chunk[300];
    printf("size, integrity check, health check\n");
    setup_with_file();
    EXPECT(file_size(ALICE, APASS, FNAME) == (int)strlen(SECRET), "size", "ok", "size ok");
    EXPECT(file_size(ALICE, WRONG, FNAME) == -1, "size", "auth_fail", "size wrong password");
    EXPECT(file_size(BOB, BPASS, FNAME) == -1, "size", "not_owner", "size non-owner");
    EXPECT(file_size(ALICE, APASS, "missing.txt") == -1, "size", "not_found", "size missing file");

    EXPECT(file_integrity_check(ALICE, APASS, FNAME) == 1, "check", "ok", "check ok");
    EXPECT(file_integrity_check(ALICE, WRONG, FNAME) == -1, "check", "auth_fail", "check wrong password");
    EXPECT(file_integrity_check(BOB, BPASS, FNAME) == -1, "check", "not_owner", "check non-owner");
    EXPECT(file_integrity_check(ALICE, APASS, "missing.txt") == -1, "check", "not_found", "check missing file");

    EXPECT(system_health_check() == 1, "health", "ok", "health ok");
    CHECK(strcmp(F[1], "-") == 0 && strcmp(F[3], "-") == 0, "health: no user, no file");

    flip_byte("st/" FNAME ".meta", 3);
    EXPECT(file_size(ALICE, APASS, FNAME) == -1, "size", "integrity_fail", "size tampered meta");
    EXPECT(file_integrity_check(ALICE, APASS, FNAME) == -1, "check", "integrity_fail", "check tampered meta");
    EXPECT(system_health_check() == -1, "health", "integrity_fail", "health tampered meta");
    flip_byte("st/" FNAME ".meta", 3);
    one_chunk(chunk, sizeof chunk);
    flip_byte(chunk, 41);
    EXPECT(file_integrity_check(ALICE, APASS, FNAME) == -1, "check", "integrity_fail", "check tampered chunk");
    EXPECT(system_health_check() == -1, "health", "integrity_fail", "health tampered chunk");
    flip_byte(chunk, 41);
    MUST(rename("st/master.key", "mk.bak") == 0);
    EXPECT(system_health_check() == -1, "health", "error", "health without master key");
    MUST(rename("mk.bak", "st/master.key") == 0);
    teardown();
}

static void test_privacy_and_robustness(void)
{
    char out[300], *s;
    printf("privacy and robustness\n");
    setup_with_file();
    snprintf(out, sizeof out, "%s/out.txt", work);
    put("plain.txt", SECRET, strlen(SECRET));
    MUST(encrypt_file(ALICE, APASS, "plain.txt") == 1);
    MUST(decrypt_file(ALICE, APASS, FNAME, out) == 1);
    MUST(read_eq(ALICE, APASS, FNAME, 0, 100, SECRET));
    MUST(write_to_file(ALICE, APASS, FNAME, 0, SECRET) == 1);
    MUST(file_size(BOB, BPASS, FNAME) == -1);
    MUST(file_size(ALICE, BPASS, FNAME) == -1);
    MUST(file_integrity_check(ALICE, APASS, FNAME) == 1);
    MUST(system_health_check() == 1);
    s = slurp(LOG);
    MUST(s != NULL);
    CHECK(strstr(s, SECRET) == NULL && strstr(s, "TopSecret") == NULL, "log never contains plaintext");
    CHECK(strstr(s, APASS) == NULL && strstr(s, BPASS) == NULL && strstr(s, "Pass12") == NULL,
          "log never contains passwords");
    CHECK(strstr(s, ALICE) == NULL && strstr(s, BOB) == NULL, "log never contains user names");
    CHECK(strstr(s, FNAME) == NULL && strstr(s, "plain.txt") == NULL && strstr(s, "out.txt") == NULL,
          "log never contains file names");
    free(s);

    /* the log cannot be pointed through a symlink, and failures never change results */
    MUST(unlink(LOG) == 0);
    MUST(symlink("target.csv", LOG) == 0);
    CHECK(file_size(ALICE, APASS, FNAME) == 2 * (int)strlen(SECRET) && !exists("target.csv"),
          "symlinked log path is not followed; result unchanged");
    MUST(setenv(SEFS_LOG_ENV, "/nonexistent-dir/ev.csv", 1) == 0);
    CHECK(file_size(ALICE, APASS, FNAME) == 2 * (int)strlen(SECRET), "unwritable log: result unchanged");
    CHECK(file_size(ALICE, WRONG, FNAME) == -1, "unwritable log: failure unchanged");
    MUST(mkdir("adir", 0700) == 0);
    MUST(setenv(SEFS_LOG_ENV, "adir", 1) == 0);
    CHECK(create_file(ALICE, APASS, "new.txt") == 1, "log path is a directory: result unchanged");
    teardown();
}

/* ------------------------------------------------------------------ overhead */

static double secs(const struct timespec *a, const struct timespec *b)
{
    return (double)(b->tv_sec - a->tv_sec) + (double)(b->tv_nsec - a->tv_nsec) / 1e9;
}

static void bench(void)
{
    const char *env = getenv("SEFS_LOG_BENCH_N");
    int n = env != NULL ? atoi(env) : 1000, i, done, ok_off = 1, ok_on = 1;
    double t_off = 0, t_on = 0, t_log;
    struct timespec a, b;
    const int block = 50;

    if (n < 1) n = 1;
    printf("overhead benchmark (%d small writes each way, alternating blocks of %d)\n", n, block);
    setup();
    MUST(create_file(ALICE, APASS, "off.txt") == 1 && create_file(ALICE, APASS, "on.txt") == 1);
    for (done = 0; done < n; done += block) {
        int m = n - done < block ? n - done : block;
        MUST(unsetenv(SEFS_LOG_ENV) == 0);
        clock_gettime(CLOCK_MONOTONIC, &a);
        for (i = 0; i < m; i++)
            ok_off &= write_to_file(ALICE, APASS, "off.txt", (done + i) * 10, "0123456789") == 1;
        clock_gettime(CLOCK_MONOTONIC, &b);
        t_off += secs(&a, &b);
        MUST(setenv(SEFS_LOG_ENV, logpath, 1) == 0);
        clock_gettime(CLOCK_MONOTONIC, &a);
        for (i = 0; i < m; i++)
            ok_on &= write_to_file(ALICE, APASS, "on.txt", (done + i) * 10, "0123456789") == 1;
        clock_gettime(CLOCK_MONOTONIC, &b);
        t_on += secs(&a, &b);
    }
    CHECK(ok_off && ok_on, "all benchmark writes succeeded");
    CHECK(count_lines() == n, "one log line per logged write");

    clock_gettime(CLOCK_MONOTONIC, &a);
    for (i = 0; i < n; i++)
        sefs_log_event(SEFS_OP_WRITE, ALICE, "on.txt", 0, 10, 10, SEFS_R_OK, &a);
    clock_gettime(CLOCK_MONOTONIC, &b);
    t_log = secs(&a, &b);

    printf("  MEASURED  logging OFF: %d writes in %.3f s = %.3f ms per write\n", n, t_off, t_off * 1e3 / n);
    printf("  MEASURED  logging ON : %d writes in %.3f s = %.3f ms per write\n", n, t_on, t_on * 1e3 / n);
    printf("  MEASURED  difference : %+.3f ms per write (%+.2f%%)\n",
           (t_on - t_off) * 1e3 / n, t_off > 0 ? (t_on - t_off) / t_off * 100.0 : 0.0);
    printf("  MEASURED  logger alone (sefs_log_event): %.1f us per event\n", t_log * 1e6 / n);
    teardown();
}

int main(void)
{
    MUST(getcwd(root, sizeof root) != NULL);
    snprintf(keygen, sizeof keygen, "%s/build/sefs_keygen", root);
    MUST(access(keygen, X_OK) == 0);

    test_off_by_default();
    test_header_mode_format();
    test_time();
    test_pseudonyms();
    test_create_delete();
    test_encrypt_decrypt();
    test_read_write();
    test_size_check_health();
    test_privacy_and_robustness();
    bench();
    printf("\n%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
