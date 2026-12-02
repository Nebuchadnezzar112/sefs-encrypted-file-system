/*
 * sefs_keygen.c - creates <store>/master.key with a random AES-128 key and IV.
 * Refuses to overwrite: losing the master key would make every file unreadable.
 */
#define _XOPEN_SOURCE 700

#include "sefs_format.h"
#include "sefs_fs.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/rand.h>

int main(void)
{
    const char *dir = sefs_store_dir();
    unsigned char key[SEFS_KEY_LEN], iv[SEFS_IV_LEN], raw[SEFS_MASTER_LEN];
    size_t cap = strlen(dir) + 1 + sizeof SEFS_MASTER_NAME;
    char *path = malloc(cap);
    int fd = -1, ok = 0;

    if (path == NULL) {
        fprintf(stderr, "sefs_keygen: out of memory\n");
        return 1;
    }
    snprintf(path, cap, "%s/%s", dir, SEFS_MASTER_NAME);

    if (mkdir(dir, S_IRWXU) != 0 && errno != EEXIST) {
        fprintf(stderr, "sefs_keygen: cannot create %s: %s\n", dir, strerror(errno));
        goto done;
    }
    if (RAND_bytes(key, sizeof key) != 1 || RAND_bytes(iv, sizeof iv) != 1 ||
        sefs_master_encode(key, iv, raw) != 1) {
        fprintf(stderr, "sefs_keygen: could not generate random bytes\n");
        goto done;
    }

    /* O_EXCL: the open itself fails if the file exists, so there is no race */
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        fprintf(stderr, "sefs_keygen: cannot create %s: %s\n", path, strerror(errno));
        goto done;
    }
    ok = fchmod(fd, S_IRUSR | S_IWUSR) == 0 &&
         write(fd, raw, sizeof raw) == (ssize_t)sizeof raw && fsync(fd) == 0;
    if (close(fd) != 0)
        ok = 0;
    if (ok) {
        printf("created %s\n", path);
    } else {
        fprintf(stderr, "sefs_keygen: writing %s failed\n", path);
        unlink(path);                            /* we created it, so removing it is safe */
    }

done:
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(iv, sizeof iv);
    OPENSSL_cleanse(raw, sizeof raw);
    free(path);
    return ok ? 0 : 1;
}
