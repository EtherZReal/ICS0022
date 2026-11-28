/* Tests for how secrets are handled in memory: wiping, bounded input, and
 * failure paths that must not leave plaintext behind. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "crypto.h"
#include "utils.h"

static int failures = 0;
#define CHECK(cond) do { \
    if (cond) printf("  ok    %s\n", #cond); \
    else { printf("  FAIL  %s  (line %d)\n", #cond, __LINE__); failures++; } \
} while (0)

static int all_zero(const void *p, size_t n)
{
    const unsigned char *b = p;
    while (n--) if (*b++) return 0;
    return 1;
}

/* Make stdin read from the given text. */
static void feed_stdin(const char *text)
{
    FILE *t = tmpfile();
    fputs(text, t);
    fflush(t);
    rewind(t);
    dup2(fileno(t), STDIN_FILENO);
    fclose(t);
    clearerr(stdin);
}

int main(void)
{
    setvbuf(stdin, NULL, _IONBF, 0);

    puts("wiping");
    char buf[64];
    memset(buf, 'S', sizeof(buf));
    secure_zero(buf, sizeof(buf));
    CHECK(all_zero(buf, sizeof(buf)));
    memset(buf, 'S', sizeof(buf));
    crypto_wipe(buf, sizeof(buf));
    CHECK(all_zero(buf, sizeof(buf)));

    puts("bounded input");
    char line[8];
    memset(line, 'X', sizeof(line));
    feed_stdin("abcdefghijklmnop\nnext\n");
    CHECK(read_line(line, sizeof(line)) == -2);          /* too long */
    CHECK(all_zero(line, sizeof(line)));                 /* partial secret wiped */
    CHECK(read_line(line, sizeof(line)) == 0);           /* rest was drained */
    CHECK(strcmp(line, "next") == 0);

    feed_stdin("1234567\n");                             /* exactly size-1 */
    CHECK(read_line(line, sizeof(line)) == 0);
    CHECK(strcmp(line, "1234567") == 0);

    feed_stdin("");
    CHECK(read_line(line, sizeof(line)) == -1);          /* EOF */

    puts("failed decryption leaves no plaintext");
    unsigned char key[CRYPTO_KEY_LEN], other[CRYPTO_KEY_LEN], salt[CRYPTO_SALT_LEN];
    char enc[CRYPTO_HEX_LEN(CRYPTO_MAX_FIELD_LEN)];
    char out[CRYPTO_MAX_FIELD_LEN + 1];
    CHECK(crypto_random_bytes(salt, sizeof(salt)) == 0);
    CHECK(crypto_derive_key("pw-one", salt, key) == 0);
    CHECK(crypto_derive_key("pw-two", salt, other) == 0);
    CHECK(crypto_encrypt(key, "alice|site|password", "hunter2-secret", enc, sizeof(enc)) == 0);
    memset(out, 'Z', sizeof(out));
    CHECK(crypto_decrypt(other, "alice|site|password", enc, out, sizeof(out)) == -1);
    CHECK(all_zero(out, sizeof(out)));
    memset(out, 'Z', sizeof(out));
    CHECK(crypto_decrypt(key, "alice|other|password", enc, out, sizeof(out)) == -1);
    CHECK(all_zero(out, sizeof(out)));
    CHECK(crypto_decrypt(key, "alice|site|password", enc, out, sizeof(out)) == 0);
    CHECK(strcmp(out, "hunter2-secret") == 0);
    crypto_wipe(out, sizeof(out));
    CHECK(all_zero(out, sizeof(out)));

    puts("key handling");
    CHECK(!all_zero(key, sizeof(key)));
    int locked = secure_lock(key, sizeof(key));          /* best effort */
    CHECK(locked == 0 || locked == -1);
    crypto_wipe(key, sizeof(key));
    secure_unlock(key, sizeof(key));
    CHECK(all_zero(key, sizeof(key)));

    puts(failures ? "FAILED" : "ALL PASSED");
    return failures ? 1 : 0;
}