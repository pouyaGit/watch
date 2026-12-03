/*
 * watch-enter-egress: setuid-root helper used only to place an Agent shell
 * (or one of its ancestors) into the kernel egress cgroup.
 *
 * It cannot move a process out of the cgroup, cannot target root-owned
 * processes, and cannot target unrelated Agent processes: the requested PID
 * must be the caller or one of its ancestors.  The empty target argument is
 * rejected.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define CGROUP_PROCS "/sys/fs/cgroup/watch-agent-shell/cgroup.procs"
#define OPENBOT_UID 999

static int uid_of(pid_t pid) {
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    int uid = -1;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "Uid:", 4) == 0) {
            unsigned int real = 0;
            if (sscanf(line + 4, "%u", &real) == 1) uid = (int)real;
            break;
        }
    }
    fclose(fp);
    return uid;
}

static pid_t parent_of(pid_t pid) {
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    pid_t ppid = -1;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "PPid:", 5) == 0) {
            int value = 0;
            if (sscanf(line + 5, "%d", &value) == 1) ppid = (pid_t)value;
            break;
        }
    }
    fclose(fp);
    return ppid;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: watch-enter-egress <pid>\n");
        return 2;
    }
    if (geteuid() != 0) return 3;
    pid_t target = (pid_t)atoi(argv[1]);
    if (target <= 1) return 2;
    if (uid_of(target) != OPENBOT_UID) return 4;

    /* The target must be our own parent (the Agent shell) or its ancestor. */
    pid_t cursor = getppid();
    int allowed = 0;
    for (int depth = 0; depth < 32 && cursor > 1; depth++) {
        if (cursor == target) { allowed = 1; break; }
        cursor = parent_of(cursor);
    }
    if (!allowed) return 5;

    int fd = open(CGROUP_PROCS, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "open %s: %s\n", CGROUP_PROCS, strerror(errno));
        return 6;
    }
    char value[32];
    int len = snprintf(value, sizeof(value), "%d\n", (int)target);
    ssize_t wrote = write(fd, value, (size_t)len);
    close(fd);
    if (wrote != len) {
        fprintf(stderr, "write %s: %s\n", CGROUP_PROCS, strerror(errno));
        return 7;
    }
    return 0;
}
