/*
 * sefs_cli.c - the "sefs" command-line tool: a thin shell around the SEFS library.
 *
 * Each subcommand checks its arguments, obtains the password, calls ONE library function
 * and turns the result into an exit code: 0 = success, 1 = failure (one line on stderr).
 *
 * Passwords come from SEFS_PASSWORD / SEFS_NEW_PASSWORD or from a hidden prompt, never from
 * the arguments: those are visible in the process list and in the shell history. For the same
 * reason error messages never repeat the arguments (a password may have been typed by mistake).
 */
#define _XOPEN_SOURCE 700

#include "sefs_auth.h"
#include "sefs_format.h"
#include "sefs_fs.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

/* main() of sefs_keygen.c, which the Makefile compiles with -Dmain=sefs_keygen_main */
int sefs_keygen_main(void);

/* Larger than any valid password, so a too long one is rejected and never cut to fit. */
#define PW_BUF 256

static const char HELP[] =
    "SEFS - Simulated Encrypted File System (Group 4)\n"
    "\n"
    "  sefs keygen                             create the store and its master key\n"
    "  sefs register <user>                    add a user\n"
    "  sefs deluser <user>                     remove a user (their files stay in the store)\n"
    "  sefs passwd <user>                      change a password\n"
    "  sefs create <user> <file>               create an empty file\n"
    "  sefs delete <user> <file>               delete a file\n"
    "  sefs import <user> <file>               encrypt <file> from the current directory\n"
    "  sefs export <user> <file> <out>         decrypt to the local path <out>\n"
    "  sefs read <user> <file> <pos> <len>     print part of a file\n"
    "  sefs write <user> <file> <pos> <text>   insert text (\"-\" = read it from stdin)\n"
    "  sefs size <user> <file>                 print the size in bytes\n"
    "  sefs check <user> <file>                integrity check of one file\n"
    "  sefs health                             integrity check of the whole store\n"
    "  sefs help                               show this text\n"
    "\n"
    "SEFS_STORE         store directory (default: store)\n"
    "SEFS_PASSWORD      password; if not set you are asked for it\n"
    "SEFS_NEW_PASSWORD  new password for \"passwd\"; if not set you are asked for it\n"
    "Exit code: 0 = success, 1 = failure.\n";

/* Prints the one error line. Returns the exit code, so callers can write: return fail("..."); */
static int fail(const char *msg)
{
    fprintf(stderr, "sefs: %s\n", msg);
    return 1;
}

/* ------------------------------------------------------------------ passwords and checks */

/* Fills pw from the environment variable, or else from a prompt with echo turned off. */
static int get_password(const char *env, const char *prompt, char pw[PW_BUF])
{
    const char *v = getenv(env);
    int tty;

    if (v != NULL) {
        size_t n = strlen(v);
        if (n >= PW_BUF) {
            fail("the password is too long");
            return -1;
        }
        memcpy(pw, v, n + 1);
        return 1;
    }

    /* Without a terminal OpenSSL would read the password from stdin: refuse instead. */
    tty = open("/dev/tty", O_RDWR);
    if (tty < 0) {
        fprintf(stderr, "sefs: no terminal to ask for a password; set %s\n", env);
        return -1;
    }
    close(tty);
    /* Turns echo off, and back on even if the user presses Ctrl-C. 0 = success. */
    if (EVP_read_pw_string(pw, PW_BUF - 1, prompt, 0) != 0) {
        OPENSSL_cleanse(pw, PW_BUF);
        fail("no password entered");
        return -1;
    }
    return 1;
}

static int ask_password(char pw[PW_BUF])
{
    return get_password("SEFS_PASSWORD", "Password: ", pw);
}

/* malloc'd "<store>/passwd", or NULL */
static char *passwd_path(void)
{
    const char *dir = sefs_store_dir();
    size_t cap = strlen(dir) + 1 + sizeof SEFS_PASSWD_NAME;
    char *path = malloc(cap);

    if (path != NULL)
        snprintf(path, cap, "%s/%s", dir, SEFS_PASSWD_NAME);
    return path;
}

/*
 * Explains a failed operation. An unknown user and a wrong password give the same message;
 * so do a missing file and somebody else's file.
 */
static int explain(const char *u, const char *pw, const char *otherwise)
{
    char *path = passwd_path();
    int logged_in = path != NULL && match_user(u, pw, path) == SEFS_OKAY;

    free(path);
    return fail(logged_in ? otherwise : "login failed: wrong user name or password");
}

/* Digits only, at most INT_MAX (the library works with int). */
static int parse_number(const char *s, int *out)
{
    int v = 0;

    if (*s == '\0')
        return -1;
    for (; *s != '\0'; s++) {
        int d = *s - '0';
        if (d < 0 || d > 9 || v > (INT_MAX - d) / 10)
            return -1;
        v = v * 10 + d;
    }
    *out = v;
    return 1;
}

/* ------------------------------------------------------------------ users */

static int cmd_keygen(char **a)
{
    (void)a;
    return sefs_keygen_main();                   /* prints its own messages */
}

static int cmd_register(char **a)
{
    char pw[PW_BUF];
    char *path = passwd_path();
    int rc = 1;

    if (path == NULL)
        return fail("out of memory");
    if (ask_password(pw) == 1) {
        if (register_user(a[0], pw, path) == SEFS_OKAY) {
            puts("user registered");
            rc = 0;
        } else {
            fail("cannot register: name taken, or rules broken (user: 6-31 letters/digits; "
                 "password: 9-31 letters, digits or @#$%&*()-+=)");
        }
        OPENSSL_cleanse(pw, sizeof pw);
    }
    free(path);
    return rc;
}

static int cmd_deluser(char **a)
{
    char pw[PW_BUF];
    char *path = passwd_path();
    int rc = 1;

    if (path == NULL)
        return fail("out of memory");
    if (ask_password(pw) == 1) {
        if (delete_user(a[0], pw, path) == SEFS_OKAY) {
            puts("user deleted (files they own stay in the store)");
            rc = 0;
        } else {
            explain(a[0], pw, "could not update the passwd file");
        }
        OPENSSL_cleanse(pw, sizeof pw);
    }
    free(path);
    return rc;
}

static int cmd_passwd(char **a)
{
    char pw[PW_BUF], new_pw[PW_BUF];
    char *path = passwd_path();
    int rc = 1;

    if (path == NULL)
        return fail("out of memory");
    if (ask_password(pw) == 1) {
        if (get_password("SEFS_NEW_PASSWORD", "New password: ", new_pw) == 1) {
            if (!sefs_password_ok(new_pw)) {
                fail("the new password must be 9-31 letters, digits or @#$%&*()-+=");
            } else if (change_user_password(a[0], pw, new_pw, path) == SEFS_OKAY) {
                puts("password changed");
                rc = 0;
            } else {
                explain(a[0], pw, "could not update the passwd file");
            }
            OPENSSL_cleanse(new_pw, sizeof new_pw);
        }
        OPENSSL_cleanse(pw, sizeof pw);
    }
    free(path);
    return rc;
}

/* ------------------------------------------------------------------ files */

#define NO_FILE "the file does not exist, is not yours, or is damaged"

static int cmd_create(char **a)
{
    char pw[PW_BUF];
    int rc = 0;

    if (ask_password(pw) != 1)
        return 1;
    if (create_file(a[0], pw, a[1]) == SEFS_OKAY)
        puts("file created");
    else
        rc = explain(a[0], pw, "cannot create: the name is already used, or the store is damaged");
    OPENSSL_cleanse(pw, sizeof pw);
    return rc;
}

static int cmd_delete(char **a)
{
    char pw[PW_BUF];
    int rc = 0;

    if (ask_password(pw) != 1)
        return 1;
    if (delete_file(a[0], pw, a[1]) == SEFS_OKAY)
        puts("file deleted");
    else
        rc = explain(a[0], pw, "cannot delete: " NO_FILE);
    OPENSSL_cleanse(pw, sizeof pw);
    return rc;
}

static int cmd_import(char **a)
{
    char pw[PW_BUF];
    int rc = 0;

    if (ask_password(pw) != 1)
        return 1;
    if (encrypt_file(a[0], pw, a[1]) == SEFS_OKAY)
        puts("file imported");
    else if (access(a[1], R_OK) != 0)
        rc = explain(a[0], pw, "cannot import: no readable file of that name in the current directory");
    else
        rc = explain(a[0], pw, "cannot import: not a regular file of at most 16 MiB outside the "
                               "store, or the name belongs to another user, or the store is damaged");
    OPENSSL_cleanse(pw, sizeof pw);
    return rc;
}

static int cmd_export(char **a)
{
    char pw[PW_BUF];
    int rc = 0;

    if (ask_password(pw) != 1)
        return 1;
    if (decrypt_file(a[0], pw, a[1], a[2]) == SEFS_OKAY)
        puts("file exported");
    else
        rc = explain(a[0], pw, "cannot export: " NO_FILE
                               ", or the output path is inside the store or not writable");
    OPENSSL_cleanse(pw, sizeof pw);
    return rc;
}

static int cmd_read(char **a)
{
    char pw[PW_BUF];
    char *text;
    size_t n;
    int pos, len, rc = 0;

    if (parse_number(a[2], &pos) != 1 || parse_number(a[3], &len) != 1)
        return fail("position and length must be whole numbers from 0 to 2147483647");
    if (ask_password(pw) != 1)
        return 1;

    text = read_from_file(a[0], pw, a[1], pos, len);
    if (text == NULL) {
        rc = explain(a[0], pw, "cannot read: " NO_FILE ", or the position is past its end");
    } else {
        n = strlen(text);
        /*
         * The library returns a C string, which seems to end at the first zero byte. If we got
         * less than we asked for, make sure that is because the file ends there.
         */
        if (n < (size_t)len && (size_t)pos + n != (size_t)file_size(a[0], pw, a[1])) {
            rc = fail("cannot read: the content has zero bytes (binary file); use export");
        } else {
            fwrite(text, 1, n, stdout);          /* main() checks for output errors */
            if (isatty(STDOUT_FILENO))
                putchar('\n');                   /* keeps the prompt on its own line */
        }
        OPENSSL_cleanse(text, n);
        free(text);
    }
    OPENSSL_cleanse(pw, sizeof pw);
    return rc;
}

/* Reads all of stdin as a string. NULL after printing the reason. Caller wipes and frees. */
static char *read_stdin(void)
{
    const size_t cap = SEFS_MAX_FILE_SIZE + 2;   /* + 1 to notice too much, + 1 for the NUL */
    char *buf = malloc(cap);
    size_t n;

    if (buf == NULL) {
        fail("out of memory");
        return NULL;
    }
    n = fread(buf, 1, cap - 1, stdin);
    if (ferror(stdin))
        fail("cannot read standard input");
    else if (n > SEFS_MAX_FILE_SIZE)
        fail("the input is larger than 16 MiB");
    else if (memchr(buf, 0, n) != NULL)
        fail("the input has zero bytes (binary data); use import");
    else {
        buf[n] = '\0';
        return buf;
    }
    OPENSSL_cleanse(buf, n);
    free(buf);
    return NULL;
}

static int cmd_write(char **a)
{
    char pw[PW_BUF];
    char *from_stdin = NULL;
    int pos, rc = 0;

    if (parse_number(a[2], &pos) != 1)
        return fail("position must be a whole number from 0 to 2147483647");
    if (ask_password(pw) != 1)
        return 1;
    if (strcmp(a[3], "-") == 0) {
        from_stdin = read_stdin();
        if (from_stdin == NULL) {
            OPENSSL_cleanse(pw, sizeof pw);
            return 1;
        }
    }
    if (write_to_file(a[0], pw, a[1], pos, from_stdin != NULL ? from_stdin : a[3]) == SEFS_OKAY)
        puts("text written");
    else
        rc = explain(a[0], pw, "cannot write: " NO_FILE ", or the position is past its end, "
                               "or it would exceed 16 MiB");
    if (from_stdin != NULL) {
        OPENSSL_cleanse(from_stdin, strlen(from_stdin));
        free(from_stdin);
    }
    OPENSSL_cleanse(pw, sizeof pw);
    return rc;
}

static int cmd_size(char **a)
{
    char pw[PW_BUF];
    int size, rc = 0;

    if (ask_password(pw) != 1)
        return 1;
    size = file_size(a[0], pw, a[1]);
    if (size >= 0)
        printf("%d\n", size);
    else
        rc = explain(a[0], pw, "cannot get the size: " NO_FILE);
    OPENSSL_cleanse(pw, sizeof pw);
    return rc;
}

static int cmd_check(char **a)
{
    char pw[PW_BUF];
    int rc = 0;

    if (ask_password(pw) != 1)
        return 1;
    if (file_integrity_check(a[0], pw, a[1]) == SEFS_OKAY)
        puts("integrity OK");
    else
        rc = explain(a[0], pw, "integrity check FAILED: " NO_FILE);
    OPENSSL_cleanse(pw, sizeof pw);
    return rc;
}

static int cmd_health(char **a)
{
    (void)a;
    if (system_health_check() != SEFS_OKAY)
        return fail("store is NOT healthy: a file was changed or is missing, "
                    "or master.key is missing or invalid");
    puts("store is healthy");
    return 0;
}

static int cmd_help(char **a)
{
    (void)a;
    fputs(HELP, stdout);
    return 0;
}

/* ------------------------------------------------------------------ main */

static const struct {
    const char *name;
    int         nargs;                           /* exact number of arguments after the name */
    int         needs_store;                     /* the store directory must exist already */
    int         has_file;                        /* argument 2 is a SEFS file name */
    int       (*run)(char **args);
} COMMANDS[] = {
    { "keygen",   0, 0, 0, cmd_keygen   },
    { "register", 1, 1, 0, cmd_register },
    { "deluser",  1, 1, 0, cmd_deluser  },
    { "passwd",   1, 1, 0, cmd_passwd   },
    { "create",   2, 1, 1, cmd_create   },
    { "delete",   2, 1, 1, cmd_delete   },
    { "import",   2, 1, 1, cmd_import   },
    { "export",   3, 1, 1, cmd_export   },
    { "read",     4, 1, 1, cmd_read     },
    { "write",    4, 1, 1, cmd_write    },
    { "size",     2, 1, 1, cmd_size     },
    { "check",    2, 1, 1, cmd_check    },
    { "health",   0, 1, 0, cmd_health   },
    { "help",     0, 0, 0, cmd_help     },
};

int main(int argc, char **argv)
{
    struct stat st;
    size_t i;
    int rc;

    for (i = 0; i < sizeof COMMANDS / sizeof COMMANDS[0]; i++)
        if (argc >= 2 && strcmp(argv[1], COMMANDS[i].name) == 0)
            break;
    if (i == sizeof COMMANDS / sizeof COMMANDS[0])
        return fail("missing or unknown command (see: sefs help)");
    if (argc - 2 != COMMANDS[i].nargs)
        return fail("wrong number of arguments (see: sefs help)");
    if (COMMANDS[i].needs_store && (stat(sefs_store_dir(), &st) != 0 || !S_ISDIR(st.st_mode)))
        return fail("store directory not found (set SEFS_STORE, or run: sefs keygen)");
    if (COMMANDS[i].has_file && !sefs_filename_ok(argv[3]))
        return fail("invalid file name: use 1-64 letters, digits, '.', '_' or '-', no directories");

    rc = COMMANDS[i].run(argv + 2);
    if (fflush(stdout) != 0 || ferror(stdout)) {
        /* A failed command has already printed its one message. */
        if (rc == 0)
            fail("cannot write to standard output");
        rc = 1;
    }
    return rc;
}
