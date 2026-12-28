/*
 * petard_pool.c — Minimal portable POSIX child-worker spawn/reap and Unix socket unlink
 * for Petard's multi-process hardware microVM pool (`petard daemon --workers N`).
 */
#include "petard_hv.h"

#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int32_t petard_hv_spawn_child(const uint8_t *argv_nul, size_t len) {
    if (!argv_nul || len == 0) return -EINVAL;
    char *copy = (char *)malloc(len + 1);
    if (!copy) return -ENOMEM;
    memcpy(copy, argv_nul, len);
    copy[len] = '\0';

    char *argv[128];
    int argc = 0;
    size_t pos = 0;
    while (pos < len && argc < 127) {
        argv[argc++] = copy + pos;
        size_t slen = strlen(copy + pos);
        pos += slen + 1;
    }
    argv[argc] = NULL;
    if (argc == 0 || argv[0][0] == '\0') {
        free(copy);
        return -EINVAL;
    }

    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
    free(copy);
    if (rc != 0) return -rc;
    return (int32_t)pid;
}

int32_t petard_hv_stop_child(int32_t pid) {
    if (pid <= 0) return -EINVAL;
    (void)kill((pid_t)pid, SIGTERM);
    int status = 0;
    (void)waitpid((pid_t)pid, &status, 0);
    return 0;
}

int32_t petard_hv_unlink_path(const uint8_t *path, size_t len) {
    if (!path || len == 0 || len >= 256) return -EINVAL;
    char buf[256];
    memcpy(buf, path, len);
    buf[len] = '\0';
    if (unlink(buf) < 0 && errno != ENOENT) return -errno;
    return 0;
}
