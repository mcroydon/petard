/*
 * petard_shm.c — Lock-free cache-line-aligned mmap shared-memory RPC channel
 * for zero-copy multi-process Apple Silicon HVF & Linux KVM worker scaling.
 *
 * Uses file-backed MAP_SHARED memory + C11 acquire/release atomics so a parent
 * coordinator (e.g. `bloodmist --workers N`) and `posix_spawn`-ed child worker
 * processes exchange microVM requests/responses directly through shared RAM
 * with zero TCP/Unix-socket framing overhead.
 */
#include "petard_hv.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PETARD_SHM_MAGIC   0x50545348u /* "PTSH" */
#define PETARD_SHM_VERSION 1u
#define PETARD_SHM_HDR_SZ  256u
#define PETARD_SHM_MIN_CAP 4096u
#define PETARD_SHM_MAX_CAP (16u * 1024u * 1024u)

typedef struct {
    /* Cache line 0: immutable header + close flag */
    uint32_t magic;
    uint32_t version;
    uint32_t slot_cap;
    _Atomic uint32_t closed;
    uint8_t _pad0[48];

    /* Cache line 1: parent -> worker request doorbell */
    _Atomic uint64_t req_seq;
    uint32_t req_len;
    uint32_t req_flags;
    uint8_t _pad1[48];

    /* Cache line 2: worker -> parent response doorbell */
    _Atomic uint64_t resp_seq;
    uint32_t resp_len;
    uint32_t resp_status;
    uint8_t _pad2[48];

    /* Cache line 3: reserved */
    uint8_t _pad3[64];
} petard_shm_hdr_t;

typedef struct {
    int fd;
    size_t map_size;
    uint32_t slot_cap; /* Private host copy — never trust hdr->slot_cap after open */
    uint8_t *base;
    petard_shm_hdr_t *hdr;
    uint8_t *req_buf;
    uint8_t *resp_buf;
    uint64_t last_seq;
    char path[256];
} petard_shm_t;

static inline void cpu_relax(void) {
    /* Pure C11 barrier — avoids GNU inline asm (disabled by Blood external-FFI sandbox). */
    atomic_thread_fence(memory_order_seq_cst);
}

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

uint64_t petard_hv_shm_create(const uint8_t *path, size_t path_len, uint64_t slot_cap) {
    if (!path || path_len == 0 || path_len >= 255) return 0;
    if (memchr(path, '\0', path_len) != NULL) return 0;
    if (slot_cap < PETARD_SHM_MIN_CAP) slot_cap = PETARD_SHM_MIN_CAP;
    if (slot_cap > PETARD_SHM_MAX_CAP) slot_cap = PETARD_SHM_MAX_CAP;

    char pbuf[256];
    memcpy(pbuf, path, path_len);
    pbuf[path_len] = '\0';

    int fd = open(pbuf, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return 0;

    size_t total = (size_t)PETARD_SHM_HDR_SZ + (size_t)slot_cap * 2u;
    if (ftruncate(fd, (off_t)total) < 0) {
        close(fd);
        unlink(pbuf);
        return 0;
    }

    void *mem = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mem == MAP_FAILED) {
        close(fd);
        unlink(pbuf);
        return 0;
    }
    memset(mem, 0, PETARD_SHM_HDR_SZ);

    petard_shm_hdr_t *hdr = (petard_shm_hdr_t *)mem;
    hdr->magic = PETARD_SHM_MAGIC;
    hdr->version = PETARD_SHM_VERSION;
    hdr->slot_cap = (uint32_t)slot_cap;
    atomic_store_explicit(&hdr->closed, 0u, memory_order_relaxed);
    atomic_store_explicit(&hdr->req_seq, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&hdr->resp_seq, 0ULL, memory_order_release);

    petard_shm_t *ch = (petard_shm_t *)calloc(1, sizeof(petard_shm_t));
    if (!ch) {
        munmap(mem, total);
        close(fd);
        unlink(pbuf);
        return 0;
    }
    ch->fd = fd;
    ch->map_size = total;
    ch->slot_cap = (uint32_t)slot_cap;
    ch->base = (uint8_t *)mem;
    ch->hdr = hdr;
    ch->req_buf = ch->base + PETARD_SHM_HDR_SZ;
    ch->resp_buf = ch->req_buf + ch->slot_cap;
    ch->last_seq = 0;
    memcpy(ch->path, pbuf, path_len + 1);
    return (uint64_t)(uintptr_t)ch;
}

uint64_t petard_hv_shm_open(const uint8_t *path, size_t path_len) {
    if (!path || path_len == 0 || path_len >= 255) return 0;
    if (memchr(path, '\0', path_len) != NULL) return 0;
    char pbuf[256];
    memcpy(pbuf, path, path_len);
    pbuf[path_len] = '\0';

    int fd = open(pbuf, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;

    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) ||
        (size_t)st.st_size < PETARD_SHM_HDR_SZ + PETARD_SHM_MIN_CAP * 2u) {
        close(fd);
        return 0;
    }
    size_t total = (size_t)st.st_size;
    void *mem = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mem == MAP_FAILED) {
        close(fd);
        return 0;
    }

    petard_shm_hdr_t *hdr = (petard_shm_hdr_t *)mem;
    uint32_t cap = hdr->slot_cap;
    if (hdr->magic != PETARD_SHM_MAGIC || hdr->version != PETARD_SHM_VERSION ||
        cap < PETARD_SHM_MIN_CAP || cap > PETARD_SHM_MAX_CAP ||
        (size_t)PETARD_SHM_HDR_SZ + (size_t)cap * 2u > total) {
        munmap(mem, total);
        close(fd);
        return 0;
    }

    petard_shm_t *ch = (petard_shm_t *)calloc(1, sizeof(petard_shm_t));
    if (!ch) {
        munmap(mem, total);
        close(fd);
        return 0;
    }
    ch->fd = fd;
    ch->map_size = total;
    ch->slot_cap = cap;
    ch->base = (uint8_t *)mem;
    ch->hdr = hdr;
    ch->req_buf = ch->base + PETARD_SHM_HDR_SZ;
    ch->resp_buf = ch->req_buf + cap;
    ch->last_seq = atomic_load_explicit(&hdr->resp_seq, memory_order_acquire);
    memcpy(ch->path, pbuf, path_len + 1);
    return (uint64_t)(uintptr_t)ch;
}

void petard_hv_shm_close(uint64_t handle, int32_t unlink_file) {
    if (!handle) return;
    petard_shm_t *ch = (petard_shm_t *)(uintptr_t)handle;
    if (ch->hdr) {
        atomic_store_explicit(&ch->hdr->closed, 1u, memory_order_release);
    }
    if (ch->base && ch->base != MAP_FAILED) {
        munmap(ch->base, ch->map_size);
    }
    if (ch->fd >= 0) close(ch->fd);
    if (unlink_file && ch->path[0] != '\0') {
        (void)unlink(ch->path);
    }
    free(ch);
}

int32_t petard_hv_shm_submit(uint64_t handle, const uint8_t *req, size_t req_len, uint32_t flags) {
    if (!handle) return -EINVAL;
    petard_shm_t *ch = (petard_shm_t *)(uintptr_t)handle;
    if (atomic_load_explicit(&ch->hdr->closed, memory_order_acquire) != 0u) return -EPIPE;
    if (req_len > (size_t)ch->slot_cap) return -EMSGSIZE;
    if (req_len > 0 && !req) return -EINVAL;

    if (req_len > 0) memcpy(ch->req_buf, req, req_len);
    ch->hdr->req_len = (uint32_t)req_len;
    ch->hdr->req_flags = flags;
    uint64_t next = ch->last_seq + 1ULL;
    ch->last_seq = next;
    atomic_store_explicit(&ch->hdr->req_seq, next, memory_order_release);
    return 0;
}

int32_t petard_hv_shm_try_collect(uint64_t handle, uint8_t *dst, size_t dst_cap, uint32_t *out_len, uint32_t *out_status) {
    if (!handle || !out_len || !out_status) return -EINVAL;
    petard_shm_t *ch = (petard_shm_t *)(uintptr_t)handle;
    uint64_t rseq = atomic_load_explicit(&ch->hdr->resp_seq, memory_order_acquire);
    if (rseq < ch->last_seq) {
        if (atomic_load_explicit(&ch->hdr->closed, memory_order_acquire) != 0u) return -EPIPE;
        return 0; /* Still in flight */
    }
    uint32_t rlen = ch->hdr->resp_len;
    if (rlen > ch->slot_cap) return -EPROTO;
    if (rlen > dst_cap) return -ENOSPC;
    if (rlen > 0 && dst) memcpy(dst, ch->resp_buf, rlen);
    *out_len = rlen;
    *out_status = ch->hdr->resp_status;
    return 1; /* Response ready */
}

int32_t petard_hv_shm_call(uint64_t handle, const uint8_t *req, size_t req_len, uint32_t flags,
                           uint8_t *dst, size_t dst_cap, uint32_t *out_len, uint32_t *out_status, uint32_t timeout_ms) {
    int32_t rc = petard_hv_shm_submit(handle, req, req_len, flags);
    if (rc < 0) return rc;

    uint64_t deadline = (timeout_ms > 0) ? (mono_ns() + (uint64_t)timeout_ms * 1000000ULL) : 0ULL;
    uint32_t spins = 0;
    for (;;) {
        int32_t ready = petard_hv_shm_try_collect(handle, dst, dst_cap, out_len, out_status);
        if (ready == 1) return 0;
        if (ready < 0) return ready;
        if (spins < 4000u) {
            cpu_relax();
            spins++;
        } else {
            if (deadline > 0 && mono_ns() >= deadline) return -ETIMEDOUT;
            struct timespec slp = { .tv_sec = 0, .tv_nsec = 50000L }; /* 50 us */
            nanosleep(&slp, NULL);
        }
    }
}

int32_t petard_hv_shm_poll_req(uint64_t handle, uint8_t *dst, size_t dst_cap, uint32_t *out_len, uint32_t *out_flags, uint32_t timeout_ms) {
    if (!handle || !out_len || !out_flags) return -EINVAL;
    petard_shm_t *ch = (petard_shm_t *)(uintptr_t)handle;

    uint64_t deadline = (timeout_ms > 0) ? (mono_ns() + (uint64_t)timeout_ms * 1000000ULL) : 0ULL;
    uint32_t spins = 0;
    for (;;) {
        uint64_t qseq = atomic_load_explicit(&ch->hdr->req_seq, memory_order_acquire);
        if (qseq > ch->last_seq) {
            uint32_t qlen = ch->hdr->req_len;
            if (qlen > ch->slot_cap) return -EPROTO;
            if (qlen > dst_cap) return -ENOSPC;
            if (qlen > 0 && dst) memcpy(dst, ch->req_buf, qlen);
            *out_len = qlen;
            *out_flags = ch->hdr->req_flags;
            ch->last_seq = qseq;
            return 1;
        }
        if (atomic_load_explicit(&ch->hdr->closed, memory_order_acquire) != 0u) return -EPIPE;
        if (timeout_ms == 0u) return 0;
        if (spins < 2000u) {
            cpu_relax();
            spins++;
        } else {
            if (mono_ns() >= deadline) return 0;
            struct timespec slp = { .tv_sec = 0, .tv_nsec = 100000L }; /* 100 us */
            nanosleep(&slp, NULL);
        }
    }
}

int32_t petard_hv_shm_reply(uint64_t handle, const uint8_t *resp, size_t resp_len, uint32_t status) {
    if (!handle) return -EINVAL;
    petard_shm_t *ch = (petard_shm_t *)(uintptr_t)handle;
    if (resp_len > (size_t)ch->slot_cap) return -EMSGSIZE;
    if (resp_len > 0 && !resp) return -EINVAL;

    if (resp_len > 0) memcpy(ch->resp_buf, resp, resp_len);
    ch->hdr->resp_len = (uint32_t)resp_len;
    ch->hdr->resp_status = status;
    atomic_store_explicit(&ch->hdr->resp_seq, ch->last_seq, memory_order_release);
    return 0;
}
