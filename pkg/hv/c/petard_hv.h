/*
 * petard_hv.h — Minimal cross-platform hardware hypervisor C ABI for Petard.
 *
 * Implemented by:
 *   - petard_hv_macos.c (Apple Silicon ARM64 Hypervisor.framework)
 *   - petard_hv_linux.c (Linux /dev/kvm x86_64 & ARM64)
 */
#ifndef PETARD_HV_H
#define PETARD_HV_H

#include <stddef.h>
#include <stdint.h>

#define PETARD_MEM_READ  1u
#define PETARD_MEM_WRITE 2u
#define PETARD_MEM_EXEC  4u

#define PETARD_ARCH_UNKNOWN 0u
#define PETARD_ARCH_ARM64   1u
#define PETARD_ARCH_X86_64  2u

#define PETARD_EXIT_HYPERCALL    1u
#define PETARD_EXIT_TIMEOUT      2u
#define PETARD_EXIT_DATA_ABORT   3u
#define PETARD_EXIT_INSN_ABORT   4u
#define PETARD_EXIT_HALT         5u
#define PETARD_EXIT_ILLEGAL_INSN 6u
#define PETARD_EXIT_UNKNOWN      7u
#define PETARD_EXIT_ERROR        8u

#define PETARD_HV_MAX_REGIONS 16u

typedef struct {
    uint32_t kind;
    uint32_t _pad;
    uint64_t pc;
    uint64_t sp;
    uint64_t fault_addr;
    uint64_t syndrome;
    uint64_t a0; /* hypercall op / x0 / rax */
    uint64_t a1; /* arg0 / x1 / rdi */
    uint64_t a2; /* arg1 / x2 / rsi */
    uint64_t a3; /* arg2 / x3 / rdx */
    uint64_t a4; /* arg3 / x4 / rcx */
    uint64_t a5; /* arg4 / x5 / r8  */
} petard_exit_t;

typedef struct {
    uint64_t pc;
    uint64_t sp;
    uint64_t pstate;
    uint64_t gprs[31]; /* ARM64 x0..x30; x86_64 uses 0..15 */
} petard_vcpu_state_t;

/* Query host hypervisor availability: returns 1 if available, 0 otherwise. */
int32_t petard_hv_available(void);

/* Return PETARD_ARCH_ARM64 or PETARD_ARCH_X86_64. */
uint32_t petard_hv_arch(void);

/* Return host hardware page size (16384 on Apple Silicon, 4096 on x86_64). */
uint64_t petard_hv_page_size(void);

/* Return 1 if host hypervisor supports multiple concurrent VMs in one process (Linux KVM),
 * or 0 if VMs are process-scoped (macOS Hypervisor.framework -> use ShmChannel worker pool). */
int32_t petard_hv_supports_inproc_pool(void);

/* Create a new VM + 1 vCPU. Returns opaque non-zero handle or 0 on error. */
uint64_t petard_hv_create(int32_t *out_err);

/* Destroy VM + vCPU and unmap/free all guest memory regions. */
void petard_hv_destroy(uint64_t handle);

/* Allocate & map a zero-filled guest physical memory region with exact R/W/X perms. */
int32_t petard_hv_map_region(uint64_t handle, uint64_t gpa, uint64_t size, uint32_t perms);

/* Copy bytes from host buffer into mapped guest physical memory (respects region bounds). */
int32_t petard_hv_mem_write(uint64_t handle, uint64_t gpa, const uint8_t *src, size_t len);

/* Copy bytes from mapped guest physical memory into host buffer (respects region bounds). */
int32_t petard_hv_mem_read(uint64_t handle, uint64_t gpa, uint8_t *dst, size_t len);

/* Initialize vCPU entry PC, SP, and arg0 (e.g. boot_info GPA). */
int32_t petard_hv_reset_vcpu(uint64_t handle, uint64_t entry_pc, uint64_t stack_top, uint64_t boot_info_gpa);

/* Set hypercall return values in guest registers (x0/x1 on ARM64, rax/rdx on x86_64). */
int32_t petard_hv_set_ret(uint64_t handle, uint64_t ret0, uint64_t ret1);

/* Run vCPU until VMEXIT or hard wall-clock timeout_ns (0 = no timeout). */
int32_t petard_hv_run(uint64_t handle, uint64_t timeout_ns, petard_exit_t *out_exit);

/* Save full vCPU register state for sub-ms snapshot restore. */
int32_t petard_hv_save_vcpu(uint64_t handle, petard_vcpu_state_t *out_state);

/* Restore full vCPU register state from snapshot. */
int32_t petard_hv_restore_vcpu(uint64_t handle, const petard_vcpu_state_t *state);

/* Snapshot all writable (PETARD_MEM_WRITE) guest RAM into caller-provided buffer.
 * Returns total bytes required/written; if dst == NULL, just returns required size. */
typedef struct {
    uint64_t total_pages;
    uint64_t last_dirty_pages;
    uint64_t total_restores;
    uint64_t incremental_restores;
    uint64_t total_dirty_pages_restored;
    uint64_t total_bytes_saved;
} petard_dirty_stats_t;

uint64_t petard_hv_snapshot_ram_size(uint64_t handle);
int32_t petard_hv_snapshot_ram_save(uint64_t handle, uint8_t *dst, size_t cap);
int32_t petard_hv_snapshot_ram_restore(uint64_t handle, const uint8_t *src, size_t len);
int32_t petard_hv_dirty_stats(uint64_t handle, petard_dirty_stats_t *out_stats);

/* Multi-process worker pool & Unix socket helpers (implemented in petard_pool.c). */
int32_t petard_hv_spawn_child(const uint8_t *argv_nul, size_t len);
int32_t petard_hv_stop_child(int32_t pid);
int32_t petard_hv_unlink_path(const uint8_t *path, size_t len);

/* Lock-free mmap shared-memory ring IPC (implemented in petard_shm.c). */
uint64_t petard_hv_shm_create(const uint8_t *path, size_t path_len, uint64_t slot_cap);
uint64_t petard_hv_shm_open(const uint8_t *path, size_t path_len);
void petard_hv_shm_close(uint64_t handle, int32_t unlink_file);
int32_t petard_hv_shm_submit(uint64_t handle, const uint8_t *req, size_t req_len, uint32_t flags);
int32_t petard_hv_shm_try_collect(uint64_t handle, uint8_t *dst, size_t dst_cap, uint32_t *out_len, uint32_t *out_status);
int32_t petard_hv_shm_call(uint64_t handle, const uint8_t *req, size_t req_len, uint32_t flags,
                           uint8_t *dst, size_t dst_cap, uint32_t *out_len, uint32_t *out_status, uint32_t timeout_ms);
int32_t petard_hv_shm_poll_req(uint64_t handle, uint8_t *dst, size_t dst_cap, uint32_t *out_len, uint32_t *out_flags, uint32_t timeout_ms);
int32_t petard_hv_shm_reply(uint64_t handle, const uint8_t *resp, size_t resp_len, uint32_t status);

#endif
