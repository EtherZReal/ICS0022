#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "paths.h"

#define DEFAULT_DATA_DIR "data"
#define MAX_DIR_LEN      400

const char *data_dir(void)
{
    const char *d = getenv("PM_DATA_DIR");
    if (d == NULL || d[0] == '\0') {
        return DEFAULT_DATA_DIR;
    }
    return d;
}

const char *backup_dir(void)
{
    static char buf[MAX_DIR_LEN + 32];
    const char *b = getenv("PM_BACKUP_DIR");

    if (b != NULL && b[0] != '\0') {
        snprintf(buf, sizeof(buf), "%s", b);
    } else {
        snprintf(buf, sizeof(buf), "%s/backups", data_dir());
    }
    return buf;
}

/* Create the directory, or check the one that is already there: it must be
 * a real directory owned by this user, and nobody else may get in.  A folder
 * that is too open (e.g. 755 from unpacking a zip) is tightened to 700. */
static int ensure_dir(const char *path)
{
    struct stat st;

    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -1;                       /* e.g. a file with that name */
    }
    if (st.st_uid != geteuid()) {
        return -1;                       /* someone else's folder */
    }
    if ((st.st_mode & 077) != 0 && chmod(path, 0700) != 0) {
        return -1;
    }
    return 0;
}

int init_data_dirs(void)
{
    if (strlen(data_dir()) > MAX_DIR_LEN || strlen(backup_dir()) > MAX_DIR_LEN) {
        return -1;
    }
    if (ensure_dir(data_dir()) != 0) {
        return -1;
    }
    return ensure_dir(backup_dir());
}

int data_path(char *out, size_t size, const char *name)
{
    int n = snprintf(out, size, "%s/%s", data_dir(), name);
    return (n < 0 || (size_t)n >= size) ? -1 : 0;
}

FILE *data_fopen(const char *name, const char *mode)
{
    char path[512];
    if (data_path(path, sizeof(path), name) != 0) {
        return NULL;
    }
    return fopen(path, mode);
}

int data_rename(const char *from, const char *to)
{
    char a[512], b[512];
    if (data_path(a, sizeof(a), from) != 0 || data_path(b, sizeof(b), to) != 0) {
        return -1;
    }
    return rename(a, b);
}

int data_remove(const char *name)
{
    char path[512];
    if (data_path(path, sizeof(path), name) != 0) {
        return -1;
    }
    return remove(path);
}

static int lock_fd = -1;
static int lock_depth = 0;

void data_lock(void)
{
    if (lock_depth++ > 0) {
        return;
    }
    char path[512];
    if (data_path(path, sizeof(path), ".lock") != 0) {
        return;
    }
    lock_fd = open(path, O_CREAT | O_RDWR, 0600);
    if (lock_fd >= 0) {
        while (flock(lock_fd, LOCK_EX) != 0 && errno == EINTR) {
        }
    }
}

void data_unlock(void)
{
    if (lock_depth > 0 && --lock_depth == 0 && lock_fd >= 0) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        lock_fd = -1;
    }
}