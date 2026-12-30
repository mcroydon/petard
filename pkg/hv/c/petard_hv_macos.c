/*
 * petard_hv_macos.c — Apple Silicon ARM64 Hypervisor.framework backend for Petard.
 *
 * Uses stage-2 hardware memory permissions (HV_MEMORY_READ/WRITE/EXEC) for strict W^X,
 * EL1h execution with FP/SIMD enabled (CPACR_EL1), HVC #0x051B hypercalls, and a
 * dedicated cancelable watchdog pthread calling hv_vcpus_exit() for hard CPU timeouts.
 */
#if defined(__APPLE__) && defined(__arm64__)

#include "petard_hv.h"

#include <Hypervisor/Hypervisor.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    uint64_t gpa;
    uint64_t size;
    uint32_t perms;
    uint8_t *host_ptr;
    uint64_t num_pages;
    uint64_t bitmap_words;
    uint64_t *dirty_bitmap;
    uint64_t *guest_writable_bitmap;
} petard_region_t;

typedef struct {
    hv_vcpu_t vcpu;
    hv_vcpu_exit_t *exit_info;
    uint32_t num_regions;
    petard_region_t regions[PETARD_HV_MAX_REGIONS];
    uint64_t page_size;
    int dirty_tracking_armed;
    petard_dirty_stats_t dirty_stats;

    /* Persistent watchdog thread for zero-overhead hard timeout preemption */
    pthread_t wd_thread;
    pthread_mutex_t wd_mu;
    pthread_cond_t wd_cv;
    int wd_started;
    int wd_shutdown;
    int wd_armed;
    int wd_fired;
    struct timespec wd_deadline;
} petard_vm_t;

static void *watchdog_main(void *arg) {
    petard_vm_t *vm = (petard_vm_t *)arg;
    pthread_mutex_lock(&vm->wd_mu);
    while (!vm->wd_shutdown) {
        if (!vm->wd_armed) {
            pthread_cond_wait(&vm->wd_cv, &vm->wd_mu);
            continue;
        }
        struct timespec dl = vm->wd_deadline;
        int rc = pthread_cond_timedwait(&vm->wd_cv, &vm->wd_mu, &dl);
        if (rc == ETIMEDOUT && vm->wd_armed && !vm->wd_shutdown) {
            vm->wd_fired = 1;
            vm->wd_armed = 0;
            hv_vcpu_t list[1] = { vm->vcpu };
            (void)hv_vcpus_exit(list, 1);
        }
    }
    pthread_mutex_unlock(&vm->wd_mu);
    return NULL;
}

static void add_ns_to_timespec(struct timespec *ts, uint64_t add_ns) {
    uint64_t total_ns = (uint64_t)ts->tv_nsec + add_ns;
    ts->tv_sec += (time_t)(total_ns / 1000000000ULL);
    ts->tv_nsec = (long)(total_ns % 1000000000ULL);
}

int32_t petard_hv_available(void) {
    int val = 0;
    size_t sz = sizeof(val);
    if (sysctlbyname("kern.hv_support", &val, &sz, NULL, 0) != 0) {
        return 0;
    }
    return val ? 1 : 0;
}

uint32_t petard_hv_arch(void) {
    return PETARD_ARCH_ARM64;
}

uint64_t petard_hv_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    return (ps > 0) ? (uint64_t)ps : 16384ULL;
}

int32_t petard_hv_supports_inproc_pool(void) {
    /* Apple Hypervisor.framework scopes hv_vm_create() to one VM per process. */
    return 0;
}

uint64_t petard_hv_create(int32_t *out_err) {
    hv_return_t r = hv_vm_create(NULL);
    if (r != HV_SUCCESS) {
        if (out_err) *out_err = (int32_t)r;
        return 0;
    }

    petard_vm_t *vm = (petard_vm_t *)calloc(1, sizeof(petard_vm_t));
    if (!vm) {
        (void)hv_vm_destroy();
        if (out_err) *out_err = -ENOMEM;
        return 0;
    }

    r = hv_vcpu_create(&vm->vcpu, &vm->exit_info, NULL);
    if (r != HV_SUCCESS) {
        free(vm);
        (void)hv_vm_destroy();
        if (out_err) *out_err = (int32_t)r;
        return 0;
    }

    vm->page_size = petard_hv_page_size();

    pthread_mutex_init(&vm->wd_mu, NULL);
    pthread_cond_init(&vm->wd_cv, NULL);
    if (pthread_create(&vm->wd_thread, NULL, watchdog_main, vm) == 0) {
        vm->wd_started = 1;
    }

    if (out_err) *out_err = 0;
    return (uint64_t)(uintptr_t)vm;
}

void petard_hv_destroy(uint64_t handle) {
    if (!handle) return;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;

    if (vm->wd_started) {
        pthread_mutex_lock(&vm->wd_mu);
        vm->wd_shutdown = 1;
        vm->wd_armed = 0;
        pthread_cond_signal(&vm->wd_cv);
        pthread_mutex_unlock(&vm->wd_mu);
        pthread_join(vm->wd_thread, NULL);
    }
    pthread_cond_destroy(&vm->wd_cv);
    pthread_mutex_destroy(&vm->wd_mu);

    (void)hv_vcpu_destroy(vm->vcpu);
    for (uint32_t i = 0; i < vm->num_regions; i++) {
        (void)hv_vm_unmap(vm->regions[i].gpa, vm->regions[i].size);
        if (vm->regions[i].host_ptr && vm->regions[i].host_ptr != MAP_FAILED) {
            munmap(vm->regions[i].host_ptr, vm->regions[i].size);
        }
        free(vm->regions[i].dirty_bitmap);
        free(vm->regions[i].guest_writable_bitmap);
    }
    (void)hv_vm_destroy();
    free(vm);
}

int32_t petard_hv_map_region(uint64_t handle, uint64_t gpa, uint64_t size, uint32_t perms) {
    if (!handle || size == 0) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    if (vm->num_regions >= PETARD_HV_MAX_REGIONS) return -ENOSPC;

    uint64_t ps = petard_hv_page_size();
    if ((gpa & (ps - 1)) != 0 || (size & (ps - 1)) != 0) return -EINVAL;
    if (gpa + size < gpa) return -EINVAL;

    /* Reject overlap with existing mapped regions */
    for (uint32_t i = 0; i < vm->num_regions; i++) {
        uint64_t a0 = vm->regions[i].gpa;
        uint64_t a1 = a0 + vm->regions[i].size;
        if (gpa < a1 && (gpa + size) > a0) return -EEXIST;
    }

    void *ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) return -ENOMEM;

    hv_memory_flags_t flags = 0;
    if (perms & PETARD_MEM_READ)  flags |= HV_MEMORY_READ;
    if (perms & PETARD_MEM_WRITE) flags |= HV_MEMORY_WRITE;
    if (perms & PETARD_MEM_EXEC)  flags |= HV_MEMORY_EXEC;

    hv_return_t r = hv_vm_map(ptr, gpa, size, flags);
    if (r != HV_SUCCESS) {
        munmap(ptr, size);
        return (int32_t)r;
    }

    petard_region_t *reg = &vm->regions[vm->num_regions++];
    reg->gpa = gpa;
    reg->size = size;
    reg->perms = perms;
    reg->host_ptr = (uint8_t *)ptr;
    reg->num_pages = size / ps;
    reg->bitmap_words = (reg->num_pages + 63ULL) / 64ULL;
    if (perms & PETARD_MEM_WRITE) {
        reg->dirty_bitmap = (uint64_t *)calloc(reg->bitmap_words, sizeof(uint64_t));
        reg->guest_writable_bitmap = (uint64_t *)calloc(reg->bitmap_words, sizeof(uint64_t));
    } else {
        reg->dirty_bitmap = NULL;
        reg->guest_writable_bitmap = NULL;
    }
    return 0;
}

static void mark_region_dirty_range(petard_vm_t *vm, petard_region_t *reg, uint64_t gpa, size_t len) {
    if (!reg->dirty_bitmap || len == 0) return;
    uint64_t ps = vm->page_size;
    uint64_t first = (gpa - reg->gpa) / ps;
    uint64_t last = (gpa + len - 1ULL - reg->gpa) / ps;
    if (last >= reg->num_pages) last = reg->num_pages - 1ULL;
    for (uint64_t p = first; p <= last; p++) {
        reg->dirty_bitmap[p >> 6] |= (1ULL << (p & 63ULL));
    }
}

static petard_region_t *find_region_for_range(petard_vm_t *vm, uint64_t gpa, size_t len) {
    if (gpa + len < gpa) return NULL;
    for (uint32_t i = 0; i < vm->num_regions; i++) {
        uint64_t base = vm->regions[i].gpa;
        uint64_t end = base + vm->regions[i].size;
        if (gpa >= base && (gpa + len) <= end) {
            return &vm->regions[i];
        }
    }
    return NULL;
}

int32_t petard_hv_mem_write(uint64_t handle, uint64_t gpa, const uint8_t *src, size_t len) {
    if (!handle) return -EINVAL;
    if (len == 0) return 0;
    if (!src) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    petard_region_t *reg = find_region_for_range(vm, gpa, len);
    if (!reg) return -EFAULT;
    memcpy(reg->host_ptr + (gpa - reg->gpa), src, len);
    if (vm->dirty_tracking_armed && (reg->perms & PETARD_MEM_WRITE)) {
        mark_region_dirty_range(vm, reg, gpa, len);
    }
    return 0;
}

int32_t petard_hv_mem_read(uint64_t handle, uint64_t gpa, uint8_t *dst, size_t len) {
    if (!handle) return -EINVAL;
    if (len == 0) return 0;
    if (!dst) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    petard_region_t *reg = find_region_for_range(vm, gpa, len);
    if (!reg) return -EFAULT;
    memcpy(dst, reg->host_ptr + (gpa - reg->gpa), len);
    return 0;
}

int32_t petard_hv_reset_vcpu(uint64_t handle, uint64_t entry_pc, uint64_t stack_top, uint64_t boot_info_gpa) {
    if (!handle) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;

    /* Clear X0..X30 */
    for (uint32_t i = 0; i <= 30; i++) {
        hv_return_t r = hv_vcpu_set_reg(vm->vcpu, (hv_reg_t)(HV_REG_X0 + i), 0);
        if (r != HV_SUCCESS) return (int32_t)r;
    }
    /* Pass boot_info_gpa in X0 */
    hv_return_t r = hv_vcpu_set_reg(vm->vcpu, HV_REG_X0, boot_info_gpa);
    if (r != HV_SUCCESS) return (int32_t)r;
    /* Set entry PC */
    r = hv_vcpu_set_reg(vm->vcpu, HV_REG_PC, entry_pc);
    if (r != HV_SUCCESS) return (int32_t)r;
    /* Set CPSR = EL1h (0b0101) with D,A,I,F masked = 0x3C5 */
    r = hv_vcpu_set_reg(vm->vcpu, HV_REG_CPSR, 0x3C5ULL);
    if (r != HV_SUCCESS) return (int32_t)r;
    /* Set SP_EL1 = stack_top */
    r = hv_vcpu_set_sys_reg(vm->vcpu, HV_SYS_REG_SP_EL1, stack_top);
    if (r != HV_SUCCESS) return (int32_t)r;
    /* Enable FP/NEON in EL1 & EL0: CPACR_EL1.FPEN = 0b11 (bits 21:20) */
    r = hv_vcpu_set_sys_reg(vm->vcpu, HV_SYS_REG_CPACR_EL1, (3ULL << 20));
    if (r != HV_SUCCESS) return (int32_t)r;
    /* Clean SCTLR_EL1 (MMU off, stage-2 IPA flat addressing, alignment check off) */
    r = hv_vcpu_set_sys_reg(vm->vcpu, HV_SYS_REG_SCTLR_EL1, 0x00C50838ULL);
    if (r != HV_SUCCESS) return (int32_t)r;

    return 0;
}

int32_t petard_hv_set_ret(uint64_t handle, uint64_t ret0, uint64_t ret1) {
    if (!handle) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    hv_return_t r = hv_vcpu_set_reg(vm->vcpu, HV_REG_X0, ret0);
    if (r != HV_SUCCESS) return (int32_t)r;
    r = hv_vcpu_set_reg(vm->vcpu, HV_REG_X1, ret1);
    return (r == HV_SUCCESS) ? 0 : (int32_t)r;
}

int32_t petard_hv_run(uint64_t handle, uint64_t timeout_ns, petard_exit_t *out_exit) {
    if (!handle || !out_exit) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    memset(out_exit, 0, sizeof(*out_exit));

    if (timeout_ns > 0 && vm->wd_started) {
        pthread_mutex_lock(&vm->wd_mu);
        clock_gettime(CLOCK_REALTIME, &vm->wd_deadline);
        add_ns_to_timespec(&vm->wd_deadline, timeout_ns);
        vm->wd_fired = 0;
        vm->wd_armed = 1;
        pthread_cond_signal(&vm->wd_cv);
        pthread_mutex_unlock(&vm->wd_mu);
    }

    hv_return_t r = HV_SUCCESS;
    for (;;) {
        r = hv_vcpu_run(vm->vcpu);
        if (r != HV_SUCCESS) break;

        /* Transparent stage-2 write-protect dirty page handler for writable regions only.
         * Pages in PETARD_MEM_WRITE regions are mapped HV_MEMORY_READ after snapshot save,
         * so a Data Abort (ec == 0x24) on an armed writable page can ONLY be a guest write.
         * Writes to read-only (.text/.rodata) or unmapped guard pages, and all Insn Aborts
         * (NX violations, ec == 0x20/0x21), are NEVER intercepted. */
        if (vm->dirty_tracking_armed && vm->exit_info->reason == HV_EXIT_REASON_EXCEPTION) {
            uint64_t esr = vm->exit_info->exception.syndrome;
            uint32_t ec = (uint32_t)((esr >> 26) & 0x3FULL);
            if (ec == 0x24u || ec == 0x25u) {
                uint64_t ipa = vm->exit_info->exception.physical_address;
                if (ipa == 0) ipa = vm->exit_info->exception.virtual_address;
                petard_region_t *hit = NULL;
                for (uint32_t i = 0; i < vm->num_regions; i++) {
                    petard_region_t *reg = &vm->regions[i];
                    if ((reg->perms & PETARD_MEM_WRITE) && ipa >= reg->gpa && ipa < reg->gpa + reg->size) {
                        hit = reg;
                        break;
                    }
                }
                if (hit && hit->dirty_bitmap && hit->guest_writable_bitmap) {
                    uint64_t ps = vm->page_size;
                    uint64_t pidx = (ipa - hit->gpa) / ps;
                    uint64_t bit = 1ULL << (pidx & 63ULL);
                    if ((hit->guest_writable_bitmap[pidx >> 6] & bit) == 0) {
                        uint64_t page_gpa = hit->gpa + pidx * ps;
                        if (hv_vm_protect(page_gpa, ps, HV_MEMORY_READ | HV_MEMORY_WRITE) == HV_SUCCESS) {
                            hit->dirty_bitmap[pidx >> 6] |= bit;
                            hit->guest_writable_bitmap[pidx >> 6] |= bit;
                            continue;
                        }
                    }
                }
            }
        }
        break;
    }

    int timed_out = 0;
    if (timeout_ns > 0 && vm->wd_started) {
        pthread_mutex_lock(&vm->wd_mu);
        timed_out = vm->wd_fired;
        vm->wd_armed = 0;
        vm->wd_fired = 0;
        pthread_cond_signal(&vm->wd_cv);
        pthread_mutex_unlock(&vm->wd_mu);
    }

    if (r != HV_SUCCESS) {
        out_exit->kind = PETARD_EXIT_ERROR;
        out_exit->syndrome = (uint64_t)(uint32_t)r;
        return (int32_t)r;
    }

    (void)hv_vcpu_get_reg(vm->vcpu, HV_REG_PC, &out_exit->pc);
    (void)hv_vcpu_get_sys_reg(vm->vcpu, HV_SYS_REG_SP_EL1, &out_exit->sp);

    if (timed_out || vm->exit_info->reason == HV_EXIT_REASON_CANCELED) {
        out_exit->kind = PETARD_EXIT_TIMEOUT;
        return 0;
    }

    if (vm->exit_info->reason == HV_EXIT_REASON_EXCEPTION) {
        uint64_t esr = vm->exit_info->exception.syndrome;
        uint32_t ec = (uint32_t)((esr >> 26) & 0x3FULL);
        uint32_t imm = (uint32_t)(esr & 0xFFFFULL);
        out_exit->syndrome = esr;
        out_exit->fault_addr = vm->exit_info->exception.physical_address;
        if (out_exit->fault_addr == 0) {
            out_exit->fault_addr = vm->exit_info->exception.virtual_address;
        }

        if (ec == 0x16u && imm == 0x051Bu) {
            /* HVC #0x051B (AArch64) — note ARM64 HVC automatically advances ELR_EL2/PC by 4 */
            out_exit->kind = PETARD_EXIT_HYPERCALL;
            (void)hv_vcpu_get_reg(vm->vcpu, HV_REG_X0, &out_exit->a0);
            (void)hv_vcpu_get_reg(vm->vcpu, HV_REG_X1, &out_exit->a1);
            (void)hv_vcpu_get_reg(vm->vcpu, HV_REG_X2, &out_exit->a2);
            (void)hv_vcpu_get_reg(vm->vcpu, HV_REG_X3, &out_exit->a3);
            (void)hv_vcpu_get_reg(vm->vcpu, HV_REG_X4, &out_exit->a4);
            (void)hv_vcpu_get_reg(vm->vcpu, HV_REG_X5, &out_exit->a5);
            return 0;
        }
        if (ec == 0x24u || ec == 0x25u) {
            out_exit->kind = PETARD_EXIT_DATA_ABORT;
            return 0;
        }
        if (ec == 0x20u || ec == 0x21u) {
            out_exit->kind = PETARD_EXIT_INSN_ABORT;
            return 0;
        }
        if (ec == 0x01u) {
            /* WFI/WFE trapped */
            out_exit->kind = PETARD_EXIT_HALT;
            return 0;
        }
        if (ec == 0x00u || ec == 0x0Eu || ec == 0x3Cu) {
            /* Unknown/illegal instruction or BRK */
            out_exit->kind = PETARD_EXIT_ILLEGAL_INSN;
            return 0;
        }
        out_exit->kind = PETARD_EXIT_UNKNOWN;
        return 0;
    }

    out_exit->kind = PETARD_EXIT_UNKNOWN;
    return 0;
}

int32_t petard_hv_save_vcpu(uint64_t handle, petard_vcpu_state_t *out_state) {
    if (!handle || !out_state) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    memset(out_state, 0, sizeof(*out_state));
    if (hv_vcpu_get_reg(vm->vcpu, HV_REG_PC, &out_state->pc) != HV_SUCCESS) return -EIO;
    if (hv_vcpu_get_sys_reg(vm->vcpu, HV_SYS_REG_SP_EL1, &out_state->sp) != HV_SUCCESS) return -EIO;
    if (hv_vcpu_get_reg(vm->vcpu, HV_REG_CPSR, &out_state->pstate) != HV_SUCCESS) return -EIO;
    for (uint32_t i = 0; i <= 30; i++) {
        if (hv_vcpu_get_reg(vm->vcpu, (hv_reg_t)(HV_REG_X0 + i), &out_state->gprs[i]) != HV_SUCCESS) return -EIO;
    }
    return 0;
}

int32_t petard_hv_restore_vcpu(uint64_t handle, const petard_vcpu_state_t *state) {
    if (!handle || !state) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    if (hv_vcpu_set_reg(vm->vcpu, HV_REG_PC, state->pc) != HV_SUCCESS) return -EIO;
    if (hv_vcpu_set_sys_reg(vm->vcpu, HV_SYS_REG_SP_EL1, state->sp) != HV_SUCCESS) return -EIO;
    if (hv_vcpu_set_reg(vm->vcpu, HV_REG_CPSR, state->pstate) != HV_SUCCESS) return -EIO;
    for (uint32_t i = 0; i <= 30; i++) {
        if (hv_vcpu_set_reg(vm->vcpu, (hv_reg_t)(HV_REG_X0 + i), state->gprs[i]) != HV_SUCCESS) return -EIO;
    }
    return 0;
}

uint64_t petard_hv_snapshot_ram_size(uint64_t handle) {
    if (!handle) return 0;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    uint64_t total = 0;
    for (uint32_t i = 0; i < vm->num_regions; i++) {
        if (vm->regions[i].perms & PETARD_MEM_WRITE) {
            total += vm->regions[i].size;
        }
    }
    return total;
}

int32_t petard_hv_snapshot_ram_save(uint64_t handle, uint8_t *dst, size_t cap) {
    if (!handle || !dst) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    uint64_t need = petard_hv_snapshot_ram_size(handle);
    if (cap < need) return -ENOSPC;
    size_t off = 0;
    uint64_t total_pages = 0;
    int all_protected = 1;
    for (uint32_t i = 0; i < vm->num_regions; i++) {
        petard_region_t *reg = &vm->regions[i];
        if (reg->perms & PETARD_MEM_WRITE) {
            memcpy(dst + off, reg->host_ptr, reg->size);
            off += reg->size;
            total_pages += reg->num_pages;
            if (reg->dirty_bitmap && reg->guest_writable_bitmap) {
                memset(reg->dirty_bitmap, 0, reg->bitmap_words * sizeof(uint64_t));
                memset(reg->guest_writable_bitmap, 0, reg->bitmap_words * sizeof(uint64_t));
                if (hv_vm_protect(reg->gpa, reg->size, HV_MEMORY_READ) != HV_SUCCESS) {
                    all_protected = 0;
                }
            } else {
                all_protected = 0;
            }
        }
    }
    vm->dirty_stats.total_pages = total_pages;
    if (all_protected && total_pages > 0) {
        vm->dirty_tracking_armed = 1;
    } else {
        /* Roll back protections if any region failed */
        vm->dirty_tracking_armed = 0;
        for (uint32_t i = 0; i < vm->num_regions; i++) {
            petard_region_t *reg = &vm->regions[i];
            if (reg->perms & PETARD_MEM_WRITE) {
                (void)hv_vm_protect(reg->gpa, reg->size, HV_MEMORY_READ | HV_MEMORY_WRITE);
            }
        }
    }
    return 0;
}

int32_t petard_hv_snapshot_ram_restore(uint64_t handle, const uint8_t *src, size_t len) {
    if (!handle || !src) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    uint64_t need = petard_hv_snapshot_ram_size(handle);
    if (len < need) return -EINVAL;
    vm->dirty_stats.total_restores++;

    if (vm->dirty_tracking_armed) {
        size_t off = 0;
        uint64_t ps = vm->page_size;
        uint64_t dirty_pages = 0;
        for (uint32_t i = 0; i < vm->num_regions; i++) {
            petard_region_t *reg = &vm->regions[i];
            if (!(reg->perms & PETARD_MEM_WRITE)) continue;
            /* 1. Restore only pages dirtied by guest or host writes */
            for (uint64_t w = 0; w < reg->bitmap_words; w++) {
                uint64_t bits = reg->dirty_bitmap[w];
                if (!bits) continue;
                reg->dirty_bitmap[w] = 0;
                while (bits) {
                    uint32_t b = (uint32_t)__builtin_ctzll(bits);
                    bits &= (bits - 1ULL);
                    uint64_t pidx = (w << 6) + b;
                    if (pidx < reg->num_pages) {
                        uint64_t po = pidx * ps;
                        memcpy(reg->host_ptr + po, src + off + po, ps);
                        dirty_pages++;
                    }
                }
            }
            /* 2. Coalesce contiguous guest-writable pages into minimal hv_vm_protect calls */
            uint64_t run_start = UINT64_MAX;
            uint64_t run_len = 0;
            for (uint64_t w = 0; w < reg->bitmap_words; w++) {
                uint64_t bits = reg->guest_writable_bitmap[w];
                if (!bits) {
                    if (run_len > 0) {
                        (void)hv_vm_protect(reg->gpa + run_start * ps, run_len * ps, HV_MEMORY_READ);
                        run_start = UINT64_MAX;
                        run_len = 0;
                    }
                    continue;
                }
                reg->guest_writable_bitmap[w] = 0;
                while (bits) {
                    uint32_t b = (uint32_t)__builtin_ctzll(bits);
                    bits &= (bits - 1ULL);
                    uint64_t pidx = (w << 6) + b;
                    if (pidx >= reg->num_pages) continue;
                    if (run_len == 0) {
                        run_start = pidx;
                        run_len = 1;
                    } else if (pidx == run_start + run_len) {
                        run_len++;
                    } else {
                        (void)hv_vm_protect(reg->gpa + run_start * ps, run_len * ps, HV_MEMORY_READ);
                        run_start = pidx;
                        run_len = 1;
                    }
                }
            }
            if (run_len > 0) {
                (void)hv_vm_protect(reg->gpa + run_start * ps, run_len * ps, HV_MEMORY_READ);
            }
            off += reg->size;
        }
        vm->dirty_stats.incremental_restores++;
        vm->dirty_stats.last_dirty_pages = dirty_pages;
        vm->dirty_stats.total_dirty_pages_restored += dirty_pages;
        if (vm->dirty_stats.total_pages > dirty_pages) {
            vm->dirty_stats.total_bytes_saved += (vm->dirty_stats.total_pages - dirty_pages) * ps;
        }
        return 0;
    }

    size_t off = 0;
    for (uint32_t i = 0; i < vm->num_regions; i++) {
        if (vm->regions[i].perms & PETARD_MEM_WRITE) {
            memcpy(vm->regions[i].host_ptr, src + off, vm->regions[i].size);
            off += vm->regions[i].size;
        }
    }
    return 0;
}

int32_t petard_hv_dirty_stats(uint64_t handle, petard_dirty_stats_t *out_stats) {
    if (!handle || !out_stats) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    *out_stats = vm->dirty_stats;
    return 0;
}

#endif
