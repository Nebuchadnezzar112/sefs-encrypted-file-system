/*
 * test_auth.c - tests for SEFS Part 1 (user authentication).
 * Run with:  make test      (and  make valgrind  for memory checks)
 */
#define _POSIX_C_SOURCE 200809L

#include "sefs_auth.h"
#include "sefs_format.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int passed = 0, failed = 0;

#define CHECK(cond, name) do {                                   \
        if (cond) { passed++; printf("  PASS  %s\n", name); }    \
        else      { failed++; printf("  FAIL  %s  (line %d)\n", name, __LINE__); } \
    } while (0)

static char pfile[256];

static void fresh_file(void)
{
    snprintf(pfile, sizeof pfile, "/tmp/sefs_test_passwd_%d", (int)getpid());
    unlink(pfile);
}

static int file_contains(const char *path, const char *needle)
{
    FILE *fp = fopen(path, "r");
    char buf[4096];
    size_t n;
    if (!fp) return 0;
    n = fread(buf, 1, sizeof buf - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

static int count_lines(const char *path)
{
    FILE *fp = fopen(path, "r");
    int c, lines = 0;
    if (!fp) return -1;
    while ((c = fgetc(fp)) != EOF) if (c == '\n') lines++;
    fclose(fp);
    return lines;
}

static void test_rfc6070_vectors(void)
{
    /* RFC 6070 test vectors for PBKDF2-HMAC-SHA1: prove we call the primitive correctly */
    unsigned char out[20];
    char hex[41];
    printf("PBKDF2-HMAC-SHA1 known-answer tests (RFC 6070)\n");
    sefs_pbkdf2_sha1("password", 8, (const unsigned char *)"salt", 4, 1, out, 20);
    sefs_hex_encode(out, 20, hex, sizeof hex);
    CHECK(strcmp(hex, "0c60c80f961f0e71f3a9b524af6012062fe037a6") == 0, "RFC 6070 c=1");
    sefs_pbkdf2_sha1("password", 8, (const unsigned char *)"salt", 4, 4096, out, 20);
    sefs_hex_encode(out, 20, hex, sizeof hex);
    CHECK(strcmp(hex, "4b007901b765489abead49d926f721d065a429c1") == 0, "RFC 6070 c=4096");
}

static void test_validation(void)
{
    printf("Input validation\n");
    CHECK(sefs_username_ok("alice1"),                       "username length 6 accepted");
    CHECK(sefs_username_ok("abcdefghijabcdefghijabcdefghija"), "username length 31 accepted");
    CHECK(!sefs_username_ok("alice"),                       "username length 5 rejected");
    CHECK(!sefs_username_ok("abcdefghijabcdefghijabcdefghijab"), "username length 32 rejected");
    CHECK(!sefs_username_ok("alice_01"),                    "username with '_' rejected");
    CHECK(!sefs_username_ok("alice:01"),                    "username with ':' rejected");
    CHECK(!sefs_username_ok(NULL),                          "NULL username rejected");
    CHECK(sefs_password_ok("Pass@word1"),                   "password with allowed symbols accepted");
    CHECK(sefs_password_ok("a1#$%&*()-+="),                 "all allowed symbols accepted");
    CHECK(!sefs_password_ok("Pass@wo1"),                    "password length 8 rejected");
    CHECK(!sefs_password_ok("Pass word1"),                  "password with space rejected");
    CHECK(!sefs_password_ok("Pass!word1"),                  "password with '!' rejected");
    CHECK(!sefs_password_ok("abcdefghijabcdefghijabcdefghijab"), "password length 32 rejected");
}

static void test_register_and_match(void)
{
    struct stat st;
    printf("Register / match\n");
    fresh_file();
    CHECK(register_user("alice01", "Secret#Pass1", pfile) == 1, "register new user");
    CHECK(stat(pfile, &st) == 0 && (st.st_mode & 0777) == 0600, "passwd created with mode 0600");
    CHECK(is_user_valid("alice01", pfile) == 1,               "registered user is valid");
    CHECK(match_user("alice01", "Secret#Pass1", pfile) == 1,  "correct password matches");
    CHECK(match_user("alice01", "Wrong#Pass12", pfile) == -1, "wrong password rejected");
    CHECK(is_user_valid("nobody99", pfile) == -1,             "unknown user is not valid");
    CHECK(match_user("nobody99", "Secret#Pass1", pfile) == -1,"unknown user cannot log in");
    CHECK(register_user("alice01", "Other#Pass12", pfile) == -1, "duplicate user rejected");
    CHECK(register_user("bob_bad", "Secret#Pass1", pfile) == -1, "invalid username not registered");
    CHECK(register_user("bobby01", "short", pfile) == -1,     "invalid password not registered");
    CHECK(!file_contains(pfile, "Secret#Pass1"),              "plaintext password never stored");
    CHECK(count_lines(pfile) == 1,                            "exactly one line written");
}

static void test_salts_differ(void)
{
    FILE *fp;
    char l1[256], l2[256];
    printf("Salt uniqueness\n");
    fresh_file();
    register_user("carol01", "Same#Pass123", pfile);
    register_user("david01", "Same#Pass123", pfile);
    fp = fopen(pfile, "r");
    if (fp && fgets(l1, sizeof l1, fp) && fgets(l2, sizeof l2, fp)) {
        /* compare the salt+hash parts (after the username) */
        CHECK(strcmp(strchr(l1, ':'), strchr(l2, ':')) != 0, "same password, different salt and hash");
    } else {
        CHECK(0, "same password, different salt and hash");
    }
    if (fp) fclose(fp);
}

static void test_line_format(void)
{
    char user[SEFS_USER_MAX + 1];
    unsigned char salt[SEFS_SALT_LEN], hash[SEFS_HASH_LEN];
    FILE *fp;
    char line[256];
    printf("passwd line format\n");
    fresh_file();
    register_user("erin0001", "Format#Test1", pfile);
    fp = fopen(pfile, "r");
    CHECK(fp && fgets(line, sizeof line, fp) != NULL, "line readable");
    if (fp) fclose(fp);
    CHECK(strlen(line) == strlen("erin0001") + 1 + 64 + 1 + 40 + 1,
          "line = user:64 hex:40 hex + LF");
    CHECK(sefs_passwd_parse_line(line, user, salt, hash) == 1 && strcmp(user, "erin0001") == 0,
          "line parses back");
    CHECK(sefs_passwd_parse_line("bad line", user, salt, hash) == -1, "malformed line rejected");
}

static void test_change_password(void)
{
    printf("Change password\n");
    fresh_file();
    register_user("frank001", "Old#Pass1234", pfile);
    register_user("grace001", "Grace#Pass12", pfile);
    CHECK(change_user_password("frank001", "Wrong#Pass12", "New#Pass1234", pfile) == -1,
          "change with wrong old password rejected");
    CHECK(change_user_password("frank001", "Old#Pass1234", "bad", pfile) == -1,
          "change to invalid new password rejected");
    CHECK(change_user_password("frank001", "Old#Pass1234", "New#Pass1234", pfile) == 1,
          "change with correct old password");
    CHECK(match_user("frank001", "Old#Pass1234", pfile) == -1, "old password no longer works");
    CHECK(match_user("frank001", "New#Pass1234", pfile) == 1,  "new password works");
    CHECK(match_user("grace001", "Grace#Pass12", pfile) == 1,  "other users untouched");
    CHECK(count_lines(pfile) == 2,                              "no duplicate line after change");
}

static void test_delete(void)
{
    printf("Delete user\n");
    fresh_file();
    register_user("henry001", "Henry#Pass12", pfile);
    register_user("irene001", "Irene#Pass12", pfile);
    CHECK(delete_user("henry001", "Wrong#Pass12", pfile) == -1, "delete with wrong password rejected");
    CHECK(delete_user("henry001", "Henry#Pass12", pfile) == 1,  "delete with correct password");
    CHECK(is_user_valid("henry001", pfile) == -1,               "deleted user no longer valid");
    CHECK(is_user_valid("irene001", pfile) == 1,                "other user still valid");
    CHECK(delete_user("henry001", "Henry#Pass12", pfile) == -1, "deleting twice fails");
    CHECK(register_user("henry001", "Henry#Pass99", pfile) == 1, "name can be re-registered");
}

static void test_robustness(void)
{
    FILE *fp;
    printf("Robustness\n");
    fresh_file();
    CHECK(is_user_valid("alice01", pfile) == -1,          "missing passwd file -> -1");
    CHECK(match_user("alice01", "Secret#Pass1", NULL) == -1, "NULL pFile -> -1");
    /* a file whose last line has no newline, plus a garbage line */
    fp = fopen(pfile, "w");
    if (fp) { fputs("garbage-line-without-colons", fp); fclose(fp); }
    CHECK(register_user("jack0001", "Jack#Pass123", pfile) == 1, "register after garbage line");
    CHECK(match_user("jack0001", "Jack#Pass123", pfile) == 1,    "garbage line does not break lookup");
    CHECK(count_lines(pfile) == 2,                               "newline inserted before appending");
    CHECK(change_user_password("jack0001", "Jack#Pass123", "Jack#Pass456", pfile) == 1,
          "rewrite keeps working with garbage line");
    CHECK(file_contains(pfile, "garbage-line-without-colons"),   "unrelated lines preserved");
}

int main(void)
{
    test_rfc6070_vectors();
    test_validation();
    test_register_and_match();
    test_salts_differ();
    test_line_format();
    test_change_password();
    test_delete();
    test_robustness();
    unlink(pfile);
    printf("\n%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
