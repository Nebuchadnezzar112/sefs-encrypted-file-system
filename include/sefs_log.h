/*
 * sefs_log.h - metadata-only event logging for Part B (anomaly detection).
 *
 * Logging is OFF unless the environment variable SEFS_EVENT_LOG holds a file path. When it is on,
 * each call to one of the nine SEFS file functions appends exactly one CSV line:
 *
 *   ts,user_pseudo,op,file_pseudo,position,length,bytes,result,duration_us
 *
 * Never logged: plaintext, passwords, keys, real user names, real file names.
 * User and file names are replaced by keyed pseudonyms (HMAC-SHA256 with a key derived from the
 * master key). A logging failure is silently ignored: it can never change a function's result.
 * Column meanings: docs/DATA_DICTIONARY.md. Format: docs/FORMAT.md section 13.
 */
#ifndef SEFS_LOG_H
#define SEFS_LOG_H

#include <stddef.h>
#include <time.h>

/* Operations, in the order of the "op" names in sefs_log.c */
enum sefs_log_op {
    SEFS_OP_CREATE, SEFS_OP_DELETE, SEFS_OP_ENCRYPT, SEFS_OP_DECRYPT, SEFS_OP_READ,
    SEFS_OP_WRITE, SEFS_OP_SIZE, SEFS_OP_CHECK, SEFS_OP_HEALTH
};

/* Outcomes, in the order of the "result" names in sefs_log.c */
enum sefs_log_result {
    SEFS_R_OK, SEFS_R_AUTH_FAIL, SEFS_R_NOT_OWNER, SEFS_R_NOT_FOUND, SEFS_R_INTEGRITY_FAIL,
    SEFS_R_INVALID, SEFS_R_ERROR
};

/* Marks position or length as "not applicable": the CSV field is left empty. */
#define SEFS_LOG_NA (-1L)

/* Name of the environment variable that turns logging on. */
#define SEFS_LOG_ENV     "SEFS_EVENT_LOG"
/* If set to a number, it is used as the timestamp instead of the clock (for the simulator). */
#define SEFS_SIM_TIME_ENV "SEFS_SIM_TIME"

/* The CSV header line (without the line feed). */
#define SEFS_LOG_HEADER "ts,user_pseudo,op,file_pseudo,position,length,bytes,result,duration_us"

/* 1 if SEFS_EVENT_LOG is set to a non-empty path, else 0. */
int sefs_log_enabled(void);

/* Reads the monotonic clock, used as the start time of an operation. */
void sefs_log_now(struct timespec *t);

/*
 * Appends one event line. user or file may be NULL (written as "-"). position and length may be
 * SEFS_LOG_NA. start is the time taken with sefs_log_now() before the operation.
 * Does nothing if logging is off. Never fails visibly and keeps errno unchanged.
 */
void sefs_log_event(int op, const char *user, const char *file, long position, long length,
                    size_t bytes, int result, const struct timespec *start);

/*
 * Writes the 16-hex-character pseudonym of name into out (17 bytes) using the master key of the
 * current store. Returns 1, or -1 if the master key cannot be read (out then holds "-").
 * Exposed so tests can check stability; the log itself calls it internally.
 */
int sefs_log_pseudonym(const char *name, char out[17]);

#endif /* SEFS_LOG_H */
