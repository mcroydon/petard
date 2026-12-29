/*
 * petard_guest.h — Zero-dependency freestanding guest SDK for Petard microVMs.
 *
 * Supports:
 *   - ARM64 (Apple Silicon Hypervisor.framework & Linux KVM): HVC #0x051B
 *   - x86_64 (Linux KVM): OUT 0x51B, EAX
 *
 * Build freestanding ARM64 Mach-O guest on macOS with zero extra tools:
 *   clang -O2 -ffreestanding -fno-builtin -fno-stack-protector -nostdlib \
 *     -e _petard_entry -Wl,-segaddr,__TEXT,0x20000 -I sdk guest.c -o guest.macho
 */
#ifndef PETARD_GUEST_H
#define PETARD_GUEST_H

#include <stddef.h>
#include <stdint.h>

#define PETARD_BOOT_INFO_GPA 0x00010000ULL
#define PETARD_BOOT_MAGIC    0x5045544152443031ULL /* "PETARD01" */

/* Hypercall opcodes */
#define PETARD_HC_EXIT       0ULL
#define PETARD_HC_WRITE_OUT  1ULL
#define PETARD_HC_READ_IN    2ULL
#define PETARD_HC_HOST_CALL  3ULL
#define PETARD_HC_ABORT      4ULL
#define PETARD_HC_LOG        5ULL
#define PETARD_HC_INPUT_LEN  6ULL

/* Host function IDs */
#define PETARD_FN_CLOCK_NS     1ULL
#define PETARD_FN_RANDOM_BYTES 2ULL
#define PETARD_FN_KV_GET       3ULL
#define PETARD_FN_KV_SET       4ULL
#define PETARD_FN_HTTP_FETCH   5ULL
#define PETARD_FN_R2_GET       6ULL
#define PETARD_FN_R2_PUT       7ULL
#define PETARD_FN_R2_DEL       8ULL
#define PETARD_FN_SQL_QUERY    9ULL

typedef struct {
    uint64_t magic;
    uint64_t abi_version;
    uint64_t heap_start;
    uint64_t heap_size;
    uint64_t stack_bottom;
    uint64_t stack_top;
    uint64_t input_len;
    uint64_t flags;
} petard_boot_info_t;

typedef struct {
    uint64_t r0;
    uint64_t r1;
} petard_hvc_ret_t;

static inline const petard_boot_info_t *petard_boot_info(void) {
    return (const petard_boot_info_t *)(uintptr_t)PETARD_BOOT_INFO_GPA;
}

static inline petard_hvc_ret_t petard_hvc6(
    uint64_t op, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5
) {
    petard_hvc_ret_t ret;
#if defined(__aarch64__)
    register uint64_t x0 __asm__("x0") = op;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = a2;
    register uint64_t x3 __asm__("x3") = a3;
    register uint64_t x4 __asm__("x4") = a4;
    register uint64_t x5 __asm__("x5") = a5;
    __asm__ volatile(
        "hvc #0x051b"
        : "+r"(x0), "+r"(x1)
        : "r"(x2), "r"(x3), "r"(x4), "r"(x5)
        : "memory"
    );
    ret.r0 = x0;
    ret.r1 = x1;
#elif defined(__x86_64__)
    register uint64_t rax __asm__("rax") = op;
    register uint64_t rdi __asm__("rdi") = a1;
    register uint64_t rsi __asm__("rsi") = a2;
    register uint64_t rdx __asm__("rdx") = 0x051BULL;
    register uint64_t rcx __asm__("rcx") = a4;
    register uint64_t r8  __asm__("r8")  = a5;
    register uint64_t r9  __asm__("r9")  = a3;
    __asm__ volatile(
        "outl %%eax, %%dx"
        : "+a"(rax), "+d"(rdx)
        : "D"(rdi), "S"(rsi), "c"(rcx), "r"(r8), "r"(r9)
        : "memory"
    );
    ret.r0 = rax;
    ret.r1 = rdx;
#else
#error "Unsupported Petard guest architecture"
#endif
    return ret;
}

static inline __attribute__((noreturn)) void petard_exit(uint64_t code) {
    (void)petard_hvc6(PETARD_HC_EXIT, code, 0, 0, 0, 0);
    for (;;) {
#if defined(__aarch64__)
        __asm__ volatile("wfi");
#elif defined(__x86_64__)
        __asm__ volatile("hlt");
#endif
    }
}

static inline __attribute__((noreturn)) void petard_abort(uint64_t code, const char *msg, uint64_t len) {
    (void)petard_hvc6(PETARD_HC_ABORT, code, (uint64_t)(uintptr_t)msg, len, 0, 0);
    for (;;) {}
}

static inline uint64_t petard_input_len(void) {
    return petard_hvc6(PETARD_HC_INPUT_LEN, 0, 0, 0, 0, 0).r0;
}

static inline uint64_t petard_read_in(void *dst, uint64_t len, uint64_t offset) {
    return petard_hvc6(PETARD_HC_READ_IN, (uint64_t)(uintptr_t)dst, len, offset, 0, 0).r0;
}

static inline uint64_t petard_write_out(const void *src, uint64_t len) {
    return petard_hvc6(PETARD_HC_WRITE_OUT, (uint64_t)(uintptr_t)src, len, 0, 0, 0).r0;
}

static inline uint64_t petard_log(const void *src, uint64_t len) {
    return petard_hvc6(PETARD_HC_LOG, (uint64_t)(uintptr_t)src, len, 0, 0, 0).r0;
}

static inline petard_hvc_ret_t petard_host_call(
    uint64_t fn_id, const void *req, uint64_t req_len, void *resp, uint64_t resp_cap
) {
    return petard_hvc6(
        PETARD_HC_HOST_CALL, fn_id,
        (uint64_t)(uintptr_t)req, req_len,
        (uint64_t)(uintptr_t)resp, resp_cap
    );
}

static inline uint64_t petard_strlen(const char *s) {
    uint64_t n = 0;
    while (s[n] != '\0') n++;
    return n;
}

static inline void petard_print(const char *s) {
    petard_write_out(s, petard_strlen(s));
}

/* Freestanding compiler-emitted libc intrinsics (word-aligned fast path under -mstrict-align) */
__attribute__((used))
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if ((((uintptr_t)d | (uintptr_t)s) & 7u) == 0u) {
        while (n >= 8u) {
            *(uint64_t *)d = *(const uint64_t *)s;
            d += 8; s += 8; n -= 8;
        }
    }
    while (n > 0u) { *d++ = *s++; n--; }
    return dst;
}

__attribute__((used))
void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t b = (uint8_t)c;
    if (n >= 16u) {
        while (((uintptr_t)d & 7u) != 0u) { *d++ = b; n--; }
        uint64_t w = (uint64_t)b * 0x0101010101010101ULL;
        while (n >= 8u) { *(uint64_t *)d = w; d += 8; n -= 8; }
    }
    while (n > 0u) { *d++ = b; n--; }
    return dst;
}

__attribute__((used))
void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0u) return dst;
    if (d < s) {
        return memcpy(dst, src, n);
    } else {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}

#endif
