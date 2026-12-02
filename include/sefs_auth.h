/*
 * sefs_auth.h - SEFS Part 1: user authentication with salted PBKDF2 password hashes.
 *
 * Function names, parameters and return values follow the lecturer's brief exactly.
 * Every function returns SEFS_OKAY (1) on success and SEFS_ERROR (-1) on any error.
 */
#ifndef SEFS_AUTH_H
#define SEFS_AUTH_H

#include <stddef.h>

#define SEFS_OKAY   1
#define SEFS_ERROR -1

/* Add a new user with a fresh random salt. Fails if the user already exists. */
int register_user(const char *u, const char *p, const char *pFile);

/* Remove a user. The password must match (only the owner can delete the account). */
int delete_user(const char *u, const char *p, const char *pFile);

/* 1 if u is a well-formed username that exists in pFile, otherwise -1. */
int is_user_valid(const char *u, const char *pFile);

/* 1 if p is the correct password for u, otherwise -1. */
int match_user(const char *u, const char *p, const char *pFile);

/* Replace u's password p with pn (new random salt). p must match first. */
int change_user_password(const char *u, const char *p, const char *pn, const char *pFile);

/* Helpers, also used by Parts 2 and 3 and by the tests. */
int sefs_username_ok(const char *u);
int sefs_password_ok(const char *p);

/* Thin wrapper over PKCS5_PBKDF2_HMAC_SHA1 (exposed so tests can check RFC 6070 vectors). */
int sefs_pbkdf2_sha1(const char *p, size_t plen,
                     const unsigned char *salt, size_t saltlen,
                     int iterations, unsigned char *out, size_t outlen);

#endif /* SEFS_AUTH_H */
