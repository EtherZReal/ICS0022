#ifndef LOGGING_H
#define LOGGING_H

/* Append one structured line to password_manager.log in the data directory:
 *
 *   time=2026-11-27T21:00:00Z event=ADD_CREDENTIAL user=alice target=github
 *
 * `user` and `target` may be NULL.  Every value is passed through a filter
 * that keeps only [A-Za-z0-9._-] (anything else becomes '?'), so a log line
 * can never be forged with spaces, newlines or escape codes.  Callers must
 * never pass secrets (passwords, keys, hashes). */
void log_event(const char *event, const char *user, const char *target);

#endif