#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "utils.h"

void secure_zero(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

int secure_lock(void *ptr, size_t len)
{
    return mlock(ptr, len) == 0 ? 0 : -1;
}

void secure_unlock(void *ptr, size_t len)
{
    munlock(ptr, len);
}

/* ---- Input with an idle timeout ----------------------------------------- *
 * While a session is open, every wait for input is limited: if nothing has
 * been entered for `input_timeout` seconds, the read gives up (-3), so the
 * caller can log out on its own instead of waiting for the next keypress.
 * Needs unbuffered stdin (main() sets that), otherwise poll() could miss data
 * already sitting in the stdio buffer. */
static int    input_timeout = 0;      /* seconds, 0 = wait forever */
static time_t last_activity = 0;
static int    timed_out = 0;

void input_set_timeout(int seconds)
{
    input_timeout = seconds;
    last_activity = time(NULL);
    timed_out = 0;
}

int input_timed_out(void)
{
    return timed_out;
}

/* 1 = input is ready (or no timeout set), 0 = the idle time ran out */
static int wait_for_input(void)
{
    if (input_timeout <= 0) {
        return 1;
    }
    for (;;) {
        if (timed_out) {
            return 0;
        }
        long left = (long)input_timeout - (long)(time(NULL) - last_activity);
        if (left <= 0) {
            timed_out = 1;
            return 0;
        }
        struct pollfd p = { STDIN_FILENO, POLLIN, 0 };
        int r = poll(&p, 1, (int)(left * 1000));
        if (r > 0) {
            return 1;
        }
        if (r < 0 && errno != EINTR) {
            return 1;                 /* poll failed: fall back to a normal read */
        }
    }
}

#define READ_TIMEOUT (-3)

static int next_char(void)
{
    if (!wait_for_input()) {
        return READ_TIMEOUT;
    }
    return getchar();
}

int read_line(char *buf, size_t size)
{
    size_t n = 0;
    int c;

    /* Show the prompt before waiting.  Prompts have no newline, so without
     * this they would sit in the output buffer while poll() waits for typing. */
    fflush(stdout);

    if (size == 0) {
        return -1;
    }

    while (n < size - 1) {
        c = next_char();
        if (c == READ_TIMEOUT) {
            secure_zero(buf, size);
            return READ_TIMEOUT;
        }
        if (c == EOF) {
            break;
        }
        if (c == '\n') {
            buf[n] = '\0';
            last_activity = time(NULL);
            return 0;
        }
        buf[n++] = (char)c;
    }
    buf[n] = '\0';

    if (n < size - 1) {                /* stopped early: end of input */
        if (n == 0) {
            return -1;
        }
        return 0;                      /* last line had no newline */
    }

    /* Buffer full without a newline: the line was too long (or fits exactly).
     * Drain the rest so it can't leak into the next prompt. */
    int overflow = 0;
    while ((c = next_char()) != '\n' && c != EOF) {
        if (c == READ_TIMEOUT) {
            secure_zero(buf, size);
            return READ_TIMEOUT;
        }
        overflow = 1;
    }
    last_activity = time(NULL);
    if (overflow) {
        secure_zero(buf, size);          /* may hold part of a password */
        return -2;
    }
    return 0;
}

int read_choice(void)
{
    char line[16];
    int rc = read_line(line, sizeof(line));

    if (rc == -1) {
        return -2;
    }
    if (rc == READ_TIMEOUT) {
        return READ_TIMEOUT;
    }
    if (rc != 0 || line[0] == '\0') {
        return -1;
    }

    char *end = NULL;
    long v = strtol(line, &end, 10);
    if (*end != '\0' || v < 1 || v > 99) {
        return -1;
    }
    return (int)v;
}

/* Terminal settings to put back if a signal (Ctrl-C, kill, closed window)
 * ends the program while a password prompt has echo turned off. */
static struct termios saved_tty;
static volatile sig_atomic_t tty_saved = 0;

static const int exit_signals[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT };
#define N_EXIT_SIGNALS (sizeof(exit_signals) / sizeof(exit_signals[0]))

static void restore_tty_and_exit(int sig)
{
    if (tty_saved) {
        tcsetattr(STDIN_FILENO, TCSANOW, &saved_tty);
    }
    /* End the program the normal way for this signal. */
    signal(sig, SIG_DFL);
    raise(sig);
}

int read_password(char *buf, size_t size)
{
    struct termios oldt, newt;
    struct sigaction sa, old_exit[N_EXIT_SIGNALS], old_tstp;
    int have_tty = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &oldt) == 0;

    if (have_tty) {
        saved_tty = oldt;
        tty_saved = 1;

        memset(&sa, 0, sizeof(sa));
        sigemptyset(&sa.sa_mask);
        sa.sa_handler = restore_tty_and_exit;
        for (size_t i = 0; i < N_EXIT_SIGNALS; i++) {
            sigaction(exit_signals[i], &sa, &old_exit[i]);
        }
        /* Ctrl-Z would leave the shell without echo, so it is ignored
         * while the password is being typed. */
        sa.sa_handler = SIG_IGN;
        sigaction(SIGTSTP, &sa, &old_tstp);

        newt = oldt;
        newt.c_lflag &= ~ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    }

    int rc = read_line(buf, size);

    if (have_tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        tty_saved = 0;
        for (size_t i = 0; i < N_EXIT_SIGNALS; i++) {
            sigaction(exit_signals[i], &old_exit[i], NULL);
        }
        sigaction(SIGTSTP, &old_tstp, NULL);
    }
    printf("\n");
    return rc;
}

static int name_ok(const char *s, size_t min, size_t max)
{
    size_t n = strlen(s);
    if (n < min || n > max) {
        return 0;
    }
    for (; *s; s++) {
        char c = *s;
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) {
            return 0;
        }
    }
    return 1;
}

int is_valid_account_name(const char *s) { return name_ok(s, 3, 32); }
int is_valid_site(const char *s)         { return name_ok(s, 1, 64); }

/* Bytes in the UTF-8 character at s, or 0 if it is malformed or a control
 * character (C0, DEL, or C1 U+0080-U+009F, which some terminals obey as
 * escape codes, e.g. 0x9B = CSI). */
static size_t utf8_char_len(const unsigned char *s)
{
    unsigned char c = s[0];
    size_t len;
    unsigned int cp;

    if (c < 0x20 || c == 0x7f) {
        return 0;
    }
    if (c < 0x80) {
        return 1;
    }
    if (c >= 0xC2 && c <= 0xDF) {
        len = 2; cp = c & 0x1F;
    } else if (c >= 0xE0 && c <= 0xEF) {
        len = 3; cp = c & 0x0F;
    } else if (c >= 0xF0 && c <= 0xF4) {
        len = 4; cp = c & 0x07;
    } else {
        return 0;          /* stray continuation byte, 0xC0/0xC1, 0xF5+ */
    }
    for (size_t i = 1; i < len; i++) {
        if ((s[i] & 0xC0) != 0x80) {
            return 0;      /* also stops at the terminating NUL */
        }
        cp = (cp << 6) | (s[i] & 0x3F);
    }
    if ((len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000) ||  /* overlong */
        (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF ||          /* not text */
        (cp >= 0x80 && cp <= 0x9F)) {                               /* C1 */
        return 0;
    }
    return len;
}

int is_valid_text(const char *s, size_t min, size_t max)
{
    size_t n = strlen(s);
    if (n < min || n > max) {
        return 0;
    }
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        size_t len = utf8_char_len(p);
        if (len == 0) {
            return 0;
        }
        p += len;
    }
    return 1;
}