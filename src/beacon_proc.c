#include "pompom/beacon_proc.h"

#if !defined(_WIN32) && !defined(__SWITCH__)
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

struct pompom_beacon_proc {
    pid_t pid;
    int   to_child, from_child;   /* write end, read end */
};

static int read_all(int fd, void *buf, size_t n) {
    uint8_t *p = buf;
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) return -1;
        p += r; n -= (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}

pompom_beacon_proc_t *pompom_beacon_proc_open(const char *runner_path,
                                              const pompom_beacon_assignment_t *a) {
    if (!runner_path || !a) return NULL;
    int in_pipe[2], out_pipe[2];      /* in_pipe: parent->child; out_pipe: child->parent */
    if (pipe(in_pipe) != 0) return NULL;
    if (pipe(out_pipe) != 0) { close(in_pipe[0]); close(in_pipe[1]); return NULL; }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_pipe[0]); close(in_pipe[1]); close(out_pipe[0]); close(out_pipe[1]);
        return NULL;
    }
    if (pid == 0) {
        dup2(in_pipe[0], 0);
        dup2(out_pipe[1], 1);
        close(in_pipe[0]); close(in_pipe[1]); close(out_pipe[0]); close(out_pipe[1]);
        execl(runner_path, runner_path, (char *)NULL);
        _exit(127);     /* exec failed */
    }
    close(in_pipe[0]); close(out_pipe[1]);

    pompom_beacon_proc_t *p = calloc(1, sizeof(*p));
    if (!p) {
        close(in_pipe[1]); close(out_pipe[0]);
        kill(pid, SIGKILL); waitpid(pid, NULL, 0);
        return NULL;
    }
    p->pid = pid;
    p->to_child = in_pipe[1];
    p->from_child = out_pipe[0];

    if (write_all(p->to_child, a, sizeof(*a)) != 0) {
        pompom_beacon_proc_close(p);
        return NULL;
    }
    return p;
}

void pompom_beacon_proc_close(pompom_beacon_proc_t *p) {
    if (!p) return;
    close(p->to_child);
    close(p->from_child);
    if (p->pid > 0) { kill(p->pid, SIGKILL); waitpid(p->pid, NULL, 0); }
    free(p);
}

int pompom_beacon_proc_push(pompom_beacon_proc_t *p, const uint8_t *pkt, size_t len) {
    if (!p || !pkt || !len || len > POMPOM_SET_MAX_PACKET) return -1;
    uint8_t hdr[4] = { (uint8_t)(len >> 24), (uint8_t)(len >> 16), (uint8_t)(len >> 8), (uint8_t)len };
    if (write_all(p->to_child, hdr, 4) != 0 || write_all(p->to_child, pkt, len) != 0) return -1;
    return 0;
}

size_t pompom_beacon_proc_report(pompom_beacon_proc_t *p, uint8_t out[POMPOM_SET_MAX_PACKET]) {
    if (!p) return 0;
    struct timeval tv = { 0, 0 };
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(p->from_child, &fds);
    if (select(p->from_child + 1, &fds, NULL, NULL, &tv) <= 0) return 0;   /* nothing waiting */
    uint8_t lenb[4];
    if (read_all(p->from_child, lenb, 4) != 0) return 0;
    uint32_t len = (uint32_t)lenb[0] << 24 | (uint32_t)lenb[1] << 16 |
                  (uint32_t)lenb[2] << 8 | lenb[3];
    if (!len || len > POMPOM_SET_MAX_PACKET || read_all(p->from_child, out, len) != 0) return 0;
    return len;
}

#else  /* no process backend on this platform */
pompom_beacon_proc_t *pompom_beacon_proc_open(const char *runner_path,
                                              const pompom_beacon_assignment_t *a) {
    (void)runner_path; (void)a; return NULL;
}
void pompom_beacon_proc_close(pompom_beacon_proc_t *p) { (void)p; }
int pompom_beacon_proc_push(pompom_beacon_proc_t *p, const uint8_t *pkt, size_t len) {
    (void)p; (void)pkt; (void)len; return -1;
}
size_t pompom_beacon_proc_report(pompom_beacon_proc_t *p, uint8_t out[POMPOM_SET_MAX_PACKET]) {
    (void)p; (void)out; return 0;
}
#endif
