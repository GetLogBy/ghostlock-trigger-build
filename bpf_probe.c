#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/bpf.h>

/* Minimal raw syscall wrappers - no libbpf needed */
static int bpf_cmd(int cmd, union bpf_attr *attr, unsigned int size) {
    return syscall(__NR_bpf, cmd, attr, size);
}

static void try_map(int map_type, int key_size, int value_size, int max_entries, const char *name) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type = map_type;
    attr.key_size = key_size;
    attr.value_size = value_size;
    attr.max_entries = max_entries;
    int fd = bpf_cmd(BPF_MAP_CREATE, &attr, sizeof(attr));
    printf("[%s] map_type=%d fd=%d errno=%d (%s)\n",
           name, map_type, fd, errno, strerror(errno));
    if (fd >= 0) close(fd);
}

int main(void) {
    printf("=== BPF syscall probe (aarch64) ===\n");
    printf("uid=%d euid=%d\n", getuid(), geteuid());

    /* Check if bpf syscall exists at all */
    errno = 0;
    long r = syscall(__NR_bpf, 0xffff, NULL, 0);
    printf("invalid-cmd probe: ret=%ld errno=%d (%s)\n", r, errno, strerror(errno));

    /* Try common map types */
    try_map(BPF_MAP_TYPE_ARRAY, 4, 4, 16, "ARRAY");
    try_map(BPF_MAP_TYPE_HASH, 4, 4, 16, "HASH");
    try_map(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 16, "PERF_EVENT_ARRAY");

    /* Try reading unprivileged_bpf_disabled */
    FILE *f = fopen("/proc/sys/kernel/unprivileged_bpf_disabled", "r");
    if (f) {
        char buf[64] = {0};
        if (fgets(buf, sizeof(buf), f)) printf("unprivileged_bpf_disabled=%s", buf);
        fclose(f);
    } else {
        printf("unprivileged_bpf_disabled: unreadable (errno=%d)\n", errno);
    }

    printf("=== done ===\n");
    return 0;
}
