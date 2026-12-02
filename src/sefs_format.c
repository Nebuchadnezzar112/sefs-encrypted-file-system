/*
 * sefs_format.c - on-disk format helpers (hex encoding, passwd lines).
 * See sefs_format.h for which decisions are PROVISIONAL.
 */
#include "sefs_format.h"

#include <stdio.h>
#include <string.h>

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;   /* PROVISIONAL: accept uppercase */
    return -1;
}

int sefs_hex_encode(const unsigned char *in, size_t len, char *out, size_t out_size)
{
    static const char digits[] = "0123456789abcdef";   /* PROVISIONAL: lowercase */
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

    /* PROVISIONAL: ':' separator, LF line ending */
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
