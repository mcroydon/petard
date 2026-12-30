/*
 * petard_hv_linux.c — Linux /dev/kvm backend for Petard (x86_64 & ARM64).
 *
 * Implements the identical petard_hv.h ABI on Linux KVM:
 *   - x86_64: 64-bit long mode with 4 KB hardware page tables (exact R/W/NX per mapped region,
 *     unmapped guard pages, KVM_MEM_READONLY on non-writable slots), SSE/FXSR enabled,
 *     OUT 0x51B hypercall trap, CR2/RIP Data vs Insn Abort decoding, and SIGUSR1 watchdog.
 *   - aarch64: EL1h via KVM_ARM_VCPU_INIT, HVC #0x051B hypercall trap, SIGUSR1 watchdog.
 */
#if defined(__linux__)

#define _GNU_SOURCE
#include "petard_hv.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#if defined(__aarch64__)
#include <stddef.h>
#include <asm/ptrace.h>
#endif
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    uint64_t gpa;
    uint64_t size;
    uint32_t perms;
    uint32_t slot;
    uint8_t *host_ptr;
    uint64_t num_pages;
    uint64_t bitmap_words;
    uint64_t *kvm_dirty_bitmap;
    uint64_t *host_dirty_bitmap;
} petard_region_t;

#if defined(__x86_64__)
/* 4 KB page tables covering [0 .. 64 MB) using 32 PT pages (128 KB) + PML4 + PDPT + PD = 140 KB.
 * Mapped in slot 15 at high GPA 0x0F00_0000 (240 MB) out of the way of guest RAM.
 * Plus a 4 KB read-only/exec trap page (slot 14) at 0x03FF_F000 holding a 16-vector IDT + 14-byte
 * #PF handler so BOTH Intel VT-x and AMD-V report exact CR2, RIP, and I/D (Insn vs Data) bits. */
#define PETARD_PT_GPA       0x0F000000ULL
#define PETARD_PT_NUM_PDS   32u /* 32 * 2 MB = 64 MB guest virtual/physical address space */
#define PETARD_PT_TOTAL_SZ  ((3u + PETARD_PT_NUM_PDS) * 4096ULL)
#define PETARD_TRAP_GPA     0x03FFF000ULL /* Top 4 KB of 64 MB window (pd=31, pt=511), mapped R-X */
#define PETARD_PTE_PRESENT  (1ULL << 0)
#define PETARD_PTE_WRITE    (1ULL << 1)
#define PETARD_PTE_NX       (1ULL << 63)
#endif

typedef struct {
    int kvm_fd;
    int vm_fd;
    int vcpu_fd;
    struct kvm_run *run;
    size_t run_mmap_size;
    uint32_t num_regions;
    petard_region_t regions[PETARD_HV_MAX_REGIONS];
    uint64_t page_size;
    int dirty_tracking_armed;
    petard_dirty_stats_t dirty_stats;
#if defined(__x86_64__)
    uint8_t *pt_host;
    uint64_t pt_gpa;
    uint8_t *trap_host;
#endif
    pthread_t runner_tid;
    pthread_t wd_thread;
    pthread_mutex_t wd_mu;
    pthread_cond_t wd_cv;
    int wd_started;
    int wd_shutdown;
    int wd_armed;
    int wd_fired;
    struct timespec wd_deadline;
} petard_vm_t;

static void noop_sigusr1(int sig) { (void)sig; }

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
            pthread_kill(vm->runner_tid, SIGUSR1);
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
    int fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (fd < 0) return 0;
    int ver = ioctl(fd, KVM_GET_API_VERSION, 0);
    close(fd);
    return (ver == 12) ? 1 : 0;
}

uint32_t petard_hv_arch(void) {
#if defined(__aarch64__)
    return PETARD_ARCH_ARM64;
#elif defined(__x86_64__)
    return PETARD_ARCH_X86_64;
#else
    return PETARD_ARCH_UNKNOWN;
#endif
}

uint64_t petard_hv_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    return (ps > 0) ? (uint64_t)ps : 4096ULL;
}

int32_t petard_hv_supports_inproc_pool(void) {
    /* Linux /dev/kvm allows independent concurrent KVM_CREATE_VM handles in one process. */
    return 1;
}

#if defined(__aarch64__)
#define PETARD_ARM64_CORE_REG(field) \
    (KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE | (uint64_t)(offsetof(struct kvm_regs, field) / sizeof(uint32_t)))

#define PETARD_ARM64_SYS_REG(op0, op1, crn, crm, op2) \
    (KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM64_SYSREG | \
     (((uint64_t)(op0) << KVM_REG_ARM64_SYSREG_OP0_SHIFT) & KVM_REG_ARM64_SYSREG_OP0_MASK) | \
     (((uint64_t)(op1) << KVM_REG_ARM64_SYSREG_OP1_SHIFT) & KVM_REG_ARM64_SYSREG_OP1_MASK) | \
     (((uint64_t)(crn) << KVM_REG_ARM64_SYSREG_CRN_SHIFT) & KVM_REG_ARM64_SYSREG_CRN_MASK) | \
     (((uint64_t)(crm) << KVM_REG_ARM64_SYSREG_CRM_SHIFT) & KVM_REG_ARM64_SYSREG_CRM_MASK) | \
     (((uint64_t)(op2) << KVM_REG_ARM64_SYSREG_OP2_SHIFT) & KVM_REG_ARM64_SYSREG_OP2_MASK))

#define PETARD_SYSREG_SCTLR_EL1 PETARD_ARM64_SYS_REG(3, 0, 1, 0, 0)
#define PETARD_SYSREG_CPACR_EL1 PETARD_ARM64_SYS_REG(3, 0, 1, 0, 2)
#define PETARD_SYSREG_ESR_EL1   PETARD_ARM64_SYS_REG(3, 0, 5, 2, 0)
#define PETARD_SYSREG_FAR_EL1   PETARD_ARM64_SYS_REG(3, 0, 6, 0, 0)

static int arm64_set_one_reg(int vcpu_fd, uint64_t id, uint64_t val) {
    struct kvm_one_reg reg = { .id = id, .addr = (uint64_t)(uintptr_t)&val };
    return (ioctl(vcpu_fd, KVM_SET_ONE_REG, &reg) < 0) ? -errno : 0;
}

static int arm64_get_one_reg(int vcpu_fd, uint64_t id, uint64_t *out) {
    uint64_t val = 0;
    struct kvm_one_reg reg = { .id = id, .addr = (uint64_t)(uintptr_t)&val };
    if (ioctl(vcpu_fd, KVM_GET_ONE_REG, &reg) < 0) return -errno;
    *out = val;
    return 0;
}
#endif

uint64_t petard_hv_create(int32_t *out_err) {
    int kvm_fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm_fd < 0) {
        if (out_err) *out_err = -errno;
        return 0;
    }
    int vm_fd = ioctl(kvm_fd, KVM_CREATE_VM, 0);
    if (vm_fd < 0) {
        if (out_err) *out_err = -errno;
        close(kvm_fd);
        return 0;
    }
#if defined(__x86_64__)
    /* Required by Intel VT-x KVM before vCPU creation for unrestricted guest / TSS */
    (void)ioctl(vm_fd, KVM_SET_TSS_ADDR, 0xfffbd000UL);
    uint64_t ident_map = 0xfffbc000ULL;
    (void)ioctl(vm_fd, KVM_SET_IDENTITY_MAP_ADDR, &ident_map);
#endif
    int vcpu_fd = ioctl(vm_fd, KVM_CREATE_VCPU, 0);
    if (vcpu_fd < 0) {
        if (out_err) *out_err = -errno;
        close(vm_fd);
        close(kvm_fd);
        return 0;
    }
#if defined(__x86_64__)
    /* Expose host supported CPUID (LM, NX, SSE/FXSR) so KVM_SET_SREGS accepts EFER.NXE & CR4.OSFXSR */
    struct {
        struct kvm_cpuid2 hdr;
        struct kvm_cpuid_entry2 entries[128];
    } cpuid;
    memset(&cpuid, 0, sizeof(cpuid));
    cpuid.hdr.nent = 128;
    if (ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, &cpuid.hdr) == 0) {
        (void)ioctl(vcpu_fd, KVM_SET_CPUID2, &cpuid.hdr);
    }
#endif
    int mmap_sz = ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (mmap_sz <= 0) {
        if (out_err) *out_err = -errno;
        close(vcpu_fd);
        close(vm_fd);
        close(kvm_fd);
        return 0;
    }
    struct kvm_run *run = (struct kvm_run *)mmap(NULL, (size_t)mmap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_fd, 0);
    if (run == MAP_FAILED) {
        if (out_err) *out_err = -errno;
        close(vcpu_fd);
        close(vm_fd);
        close(kvm_fd);
        return 0;
    }

    petard_vm_t *vm = (petard_vm_t *)calloc(1, sizeof(petard_vm_t));
    if (!vm) {
        munmap(run, (size_t)mmap_sz);
        close(vcpu_fd);
        close(vm_fd);
        close(kvm_fd);
        if (out_err) *out_err = -ENOMEM;
        return 0;
    }
    vm->kvm_fd = kvm_fd;
    vm->vm_fd = vm_fd;
    vm->vcpu_fd = vcpu_fd;
    vm->run = run;
    vm->run_mmap_size = (size_t)mmap_sz;
    vm->page_size = petard_hv_page_size();

#if defined(__aarch64__)
    struct kvm_vcpu_init init;
    if (ioctl(vm_fd, KVM_ARM_PREFERRED_TARGET, &init) < 0 || ioctl(vcpu_fd, KVM_ARM_VCPU_INIT, &init) < 0) {
        if (out_err) *out_err = -errno;
        petard_hv_destroy((uint64_t)(uintptr_t)vm);
        return 0;
    }
#elif defined(__x86_64__)
    /* Allocate 4 KB page-table hierarchy (PML4 + PDPT + PD + 32 PT pages = 140 KB).
     * All leaf PTEs start 0 (NOT PRESENT) so unmapped guard gaps hardware-fault cleanly. */
    vm->pt_gpa = PETARD_PT_GPA;
    vm->pt_host = (uint8_t *)mmap(NULL, PETARD_PT_TOTAL_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (vm->pt_host == MAP_FAILED) {
        if (out_err) *out_err = -ENOMEM;
        petard_hv_destroy((uint64_t)(uintptr_t)vm);
        return 0;
    }
    uint64_t *pml4 = (uint64_t *)(vm->pt_host + 0x0000);
    uint64_t *pdpt = (uint64_t *)(vm->pt_host + 0x1000);
    uint64_t *pd   = (uint64_t *)(vm->pt_host + 0x2000);
    pml4[0] = (vm->pt_gpa + 0x1000ULL) | PETARD_PTE_PRESENT | PETARD_PTE_WRITE;
    pdpt[0] = (vm->pt_gpa + 0x2000ULL) | PETARD_PTE_PRESENT | PETARD_PTE_WRITE;
    for (uint32_t i = 0; i < PETARD_PT_NUM_PDS; i++) {
        uint64_t pt_page_gpa = vm->pt_gpa + ((3ULL + i) * 4096ULL);
        pd[i] = pt_page_gpa | PETARD_PTE_PRESENT | PETARD_PTE_WRITE;
    }
    struct kvm_userspace_memory_region pt_reg = {
        .slot = 15,
        .flags = 0, /* Writable by CPU hardware walker for A/D bits; unmapped in guest VA! */
        .guest_phys_addr = vm->pt_gpa,
        .memory_size = PETARD_PT_TOTAL_SZ,
        .userspace_addr = (uint64_t)(uintptr_t)vm->pt_host,
    };
    if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &pt_reg) < 0) {
        if (out_err) *out_err = -errno;
        petard_hv_destroy((uint64_t)(uintptr_t)vm);
        return 0;
    }

    /* Map 4 KB read-only/exec trap page (slot 14) with 64-bit IDT[14] (#PF) + 14-byte stub.
     * Guarantees exact CR2, RIP, and I/D (Insn vs Data) bits on both Intel VT-x and AMD-V. */
    vm->trap_host = (uint8_t *)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (vm->trap_host == MAP_FAILED) {
        if (out_err) *out_err = -ENOMEM;
        petard_hv_destroy((uint64_t)(uintptr_t)vm);
        return 0;
    }
    /* 3-entry GDT at TRAP_GPA + 0x400 (required when CPU loads CS=0x08 on #PF IDT delivery!).
     * Pre-set the Accessed bit (0x9B / 0x93) so CPU never tries to write to this R-X page under CR0.WP=1! */
    uint64_t *gdt = (uint64_t *)(vm->trap_host + 0x400);
    gdt[0] = 0x0000000000000000ULL; /* 0x00: null */
    gdt[1] = 0x00AF9B000000FFFFULL; /* 0x08: 64-bit kernel code (L=1, P=1, DPL=0, A=1) */
    gdt[2] = 0x00CF93000000FFFFULL; /* 0x10: kernel data (P=1, DPL=0, W=1, A=1) */

    uint64_t pf_stub_va = PETARD_TRAP_GPA + 0x800ULL;
    uint8_t *idt14 = vm->trap_host + (14u * 16u);
    idt14[0] = (uint8_t)(pf_stub_va & 0xFFu);
    idt14[1] = (uint8_t)((pf_stub_va >> 8) & 0xFFu);
    idt14[2] = 0x08u; /* CS selector */
    idt14[3] = 0x00u;
    idt14[4] = 0x00u; /* IST = 0 */
    idt14[5] = 0x8Eu; /* Present | DPL 0 | 64-bit Interrupt Gate */
    idt14[6] = (uint8_t)((pf_stub_va >> 16) & 0xFFu);
    idt14[7] = (uint8_t)((pf_stub_va >> 24) & 0xFFu);
    idt14[8] = (uint8_t)((pf_stub_va >> 32) & 0xFFu);
    idt14[9] = (uint8_t)((pf_stub_va >> 40) & 0xFFu);
    idt14[10] = (uint8_t)((pf_stub_va >> 48) & 0xFFu);
    idt14[11] = (uint8_t)((pf_stub_va >> 56) & 0xFFu);
    /* #PF stub: pop %rax; mov (%rsp), %rsi; mov %cr2, %rdi; mov $0x51c, %edx; outl %eax, %dx; hlt */
    static const uint8_t pf_stub[14] = {
        0x58,                   /* pop %rax (PF error code) */
        0x48, 0x8b, 0x34, 0x24, /* mov (%rsp), %rsi (faulting RIP) */
        0x0f, 0x20, 0xd7,       /* mov %cr2, %rdi (faulting VA) */
        0xba, 0x1c, 0x05, 0x00, 0x00, /* mov $0x51c, %edx */
        0xef                    /* outl %eax, %dx */
    };
    memcpy(vm->trap_host + 0x800, pf_stub, sizeof(pf_stub));
    vm->trap_host[0x800 + sizeof(pf_stub)] = 0xF4; /* hlt */

    struct kvm_userspace_memory_region trap_reg = {
        .slot = 14,
        .flags = KVM_MEM_READONLY,
        .guest_phys_addr = PETARD_TRAP_GPA,
        .memory_size = 4096,
        .userspace_addr = (uint64_t)(uintptr_t)vm->trap_host,
    };
    if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &trap_reg) < 0) {
        if (out_err) *out_err = -errno;
        petard_hv_destroy((uint64_t)(uintptr_t)vm);
        return 0;
    }
    /* Map trap page R-X (no WRITE bit!) in guest page table at pd=31, pt=511 */
    uint64_t *trap_pt = (uint64_t *)(vm->pt_host + ((3ULL + 31ULL) * 4096ULL));
    trap_pt[511] = PETARD_TRAP_GPA | PETARD_PTE_PRESENT;
#endif

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = noop_sigusr1;
    sigaction(SIGUSR1, &sa, NULL);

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

    for (uint32_t i = 0; i < vm->num_regions; i++) {
        if (vm->regions[i].host_ptr && vm->regions[i].host_ptr != MAP_FAILED) {
            munmap(vm->regions[i].host_ptr, vm->regions[i].size);
        }
        free(vm->regions[i].kvm_dirty_bitmap);
        free(vm->regions[i].host_dirty_bitmap);
    }
#if defined(__x86_64__)
    if (vm->trap_host && vm->trap_host != MAP_FAILED) {
        munmap(vm->trap_host, 4096);
    }
    if (vm->pt_host && vm->pt_host != MAP_FAILED) {
        munmap(vm->pt_host, PETARD_PT_TOTAL_SZ);
    }
#endif
    if (vm->run && vm->run != MAP_FAILED) munmap(vm->run, vm->run_mmap_size);
    if (vm->vcpu_fd >= 0) close(vm->vcpu_fd);
    if (vm->vm_fd >= 0) close(vm->vm_fd);
    if (vm->kvm_fd >= 0) close(vm->kvm_fd);
    free(vm);
}

int32_t petard_hv_map_region(uint64_t handle, uint64_t gpa, uint64_t size, uint32_t perms) {
    if (!handle || size == 0) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    if (vm->num_regions >= 14) return -ENOSPC;

    uint64_t ps = petard_hv_page_size();
    if ((gpa & (ps - 1)) != 0 || (size & (ps - 1)) != 0) return -EINVAL;
    if (gpa + size < gpa) return -EINVAL;
    for (uint32_t i = 0; i < vm->num_regions; i++) {
        uint64_t a0 = vm->regions[i].gpa;
        uint64_t a1 = a0 + vm->regions[i].size;
        if (gpa < a1 && (gpa + size) > a0) return -EEXIST;
    }

#if defined(__x86_64__)
    if (gpa + size > PETARD_TRAP_GPA || gpa + size < gpa) return -ERANGE;
#endif

    void *ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) return -ENOMEM;

    uint32_t slot = vm->num_regions;
    struct kvm_userspace_memory_region reg = {
        .slot = slot,
        .flags = (perms & PETARD_MEM_WRITE) ? KVM_MEM_LOG_DIRTY_PAGES : KVM_MEM_READONLY,
        .guest_phys_addr = gpa,
        .memory_size = size,
        .userspace_addr = (uint64_t)(uintptr_t)ptr,
    };
    if (ioctl(vm->vm_fd, KVM_SET_USER_MEMORY_REGION, &reg) < 0) {
        int err = -errno;
        munmap(ptr, size);
        return err;
    }

#if defined(__x86_64__)
    /* Populate 4 KB hardware PTEs with exact R/W/NX bits (hardware W^X + NX enforcement!). */
    uint64_t flags = PETARD_PTE_PRESENT;
    if (perms & PETARD_MEM_WRITE) flags |= PETARD_PTE_WRITE;
    if (!(perms & PETARD_MEM_EXEC)) flags |= PETARD_PTE_NX;

    for (uint64_t addr = gpa; addr < gpa + size; addr += 4096ULL) {
        uint64_t pd_idx = (addr >> 21) & 0x1FFULL;
        uint64_t pt_idx = (addr >> 12) & 0x1FFULL;
        uint64_t *pt = (uint64_t *)(vm->pt_host + ((3ULL + pd_idx) * 4096ULL));
        pt[pt_idx] = addr | flags;
    }
#endif

    petard_region_t *r = &vm->regions[vm->num_regions++];
    r->gpa = gpa;
    r->size = size;
    r->perms = perms;
    r->slot = slot;
    r->host_ptr = (uint8_t *)ptr;
    r->num_pages = size / ps;
    r->bitmap_words = (r->num_pages + 63ULL) / 64ULL;
    if (perms & PETARD_MEM_WRITE) {
        r->kvm_dirty_bitmap = (uint64_t *)calloc(r->bitmap_words, sizeof(uint64_t));
        r->host_dirty_bitmap = (uint64_t *)calloc(r->bitmap_words, sizeof(uint64_t));
    } else {
        r->kvm_dirty_bitmap = NULL;
        r->host_dirty_bitmap = NULL;
    }
    return 0;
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
    if (vm->dirty_tracking_armed && (reg->perms & PETARD_MEM_WRITE) && reg->host_dirty_bitmap) {
        uint64_t ps = vm->page_size;
        uint64_t first = (gpa - reg->gpa) / ps;
        uint64_t last = (gpa + len - 1ULL - reg->gpa) / ps;
        if (last >= reg->num_pages) last = reg->num_pages - 1ULL;
        for (uint64_t p = first; p <= last; p++) {
            reg->host_dirty_bitmap[p >> 6] |= (1ULL << (p & 63ULL));
        }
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
#if defined(__x86_64__)
    struct kvm_sregs sregs;
    if (ioctl(vm->vcpu_fd, KVM_GET_SREGS, &sregs) < 0) return -errno;
    sregs.cr3 = vm->pt_gpa;
    /* PAE (bit 5) | OSFXSR (bit 9) | OSXMMEXCPT (bit 10) for full 64-bit SSE/XMM support */
    sregs.cr4 = (1ULL << 5) | (1ULL << 9) | (1ULL << 10);
    /* PE | MP | ET | NE | WP | PG (WP enforces read-only pages even in CPL0!) */
    sregs.cr0 = 0x80010033ULL;
    sregs.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11); /* LME | LMA | NXE */
    sregs.gdt.base = PETARD_TRAP_GPA + 0x400ULL;
    sregs.gdt.limit = 23u;
    sregs.idt.base = PETARD_TRAP_GPA;
    sregs.idt.limit = 0xFFu; /* Vectors 0..15 incl. #PF (14) */
    struct kvm_segment cs = {
        .base = 0, .limit = 0xFFFFFFFFu, .selector = 0x08,
        .type = 11, .present = 1, .dpl = 0, .db = 0, .s = 1, .l = 1, .g = 1,
    };
    struct kvm_segment ds = {
        .base = 0, .limit = 0xFFFFFFFFu, .selector = 0x10,
        .type = 3, .present = 1, .dpl = 0, .db = 1, .s = 1, .l = 0, .g = 1,
    };
    struct kvm_segment tr = {
        .base = 0, .limit = 0xFFFFu, .selector = 0x18,
        .type = 11, .present = 1, .dpl = 0, .db = 0, .s = 0, .l = 0, .g = 0,
    };
    struct kvm_segment ldt = {
        .base = 0, .limit = 0, .selector = 0,
        .type = 2, .present = 0, .dpl = 0, .db = 0, .s = 0, .l = 0, .g = 0, .unusable = 1,
    };
    sregs.cs = cs;
    sregs.ds = ds; sregs.es = ds; sregs.fs = ds; sregs.gs = ds; sregs.ss = ds;
    sregs.tr = tr;
    sregs.ldt = ldt;
    if (ioctl(vm->vcpu_fd, KVM_SET_SREGS, &sregs) < 0) return -errno;

    struct kvm_regs regs;
    memset(&regs, 0, sizeof(regs));
    regs.rip = entry_pc;
    /* SysV x86_64 ABI: RSP % 16 == 8 on function entry (simulates CALL pushing 8B return addr) */
    regs.rsp = stack_top - 8ULL;
    regs.rdi = boot_info_gpa;
    regs.rflags = 0x2ULL;
    if (ioctl(vm->vcpu_fd, KVM_SET_REGS, &regs) < 0) return -errno;
    return 0;
#elif defined(__aarch64__)
    /* Zero X0..X30, pass boot_info_gpa in X0, enter EL1h with DAIF masked and FP/NEON enabled. */
    for (uint32_t i = 0; i <= 30; i++) {
        uint64_t val = (i == 0) ? boot_info_gpa : 0ULL;
        int rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[i]), val);
        if (rc < 0) return rc;
    }
    int rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.pc), entry_pc);
    if (rc < 0) return rc;
    rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.pstate), 0x3C5ULL);
    if (rc < 0) return rc;
    rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(sp_el1), stack_top);
    if (rc < 0) return rc;
    rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_SYSREG_CPACR_EL1, (3ULL << 20));
    if (rc < 0) return rc;
    rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_SYSREG_SCTLR_EL1, 0x00C50838ULL);
    return rc;
#else
    (void)entry_pc; (void)stack_top; (void)boot_info_gpa;
    return -ENOSYS;
#endif
}

int32_t petard_hv_set_ret(uint64_t handle, uint64_t ret0, uint64_t ret1) {
    if (!handle) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
#if defined(__x86_64__)
    struct kvm_regs regs;
    if (ioctl(vm->vcpu_fd, KVM_GET_REGS, &regs) < 0) return -errno;
    regs.rax = ret0;
    regs.rdx = ret1;
    return (ioctl(vm->vcpu_fd, KVM_SET_REGS, &regs) < 0) ? -errno : 0;
#elif defined(__aarch64__)
    int rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[0]), ret0);
    if (rc < 0) return rc;
    return arm64_set_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[1]), ret1);
#else
    (void)ret0; (void)ret1;
    return -ENOSYS;
#endif
}

int32_t petard_hv_run(uint64_t handle, uint64_t timeout_ns, petard_exit_t *out_exit) {
    if (!handle || !out_exit) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    memset(out_exit, 0, sizeof(*out_exit));

    if (timeout_ns > 0 && vm->wd_started) {
        pthread_mutex_lock(&vm->wd_mu);
        vm->runner_tid = pthread_self();
        clock_gettime(CLOCK_REALTIME, &vm->wd_deadline);
        add_ns_to_timespec(&vm->wd_deadline, timeout_ns);
        vm->wd_fired = 0;
        vm->wd_armed = 1;
        pthread_cond_signal(&vm->wd_cv);
        pthread_mutex_unlock(&vm->wd_mu);
    }

    int rc = ioctl(vm->vcpu_fd, KVM_RUN, 0);
    int saved_err = errno;

    int timed_out = 0;
    if (timeout_ns > 0 && vm->wd_started) {
        pthread_mutex_lock(&vm->wd_mu);
        timed_out = vm->wd_fired;
        vm->wd_armed = 0;
        vm->wd_fired = 0;
        pthread_cond_signal(&vm->wd_cv);
        pthread_mutex_unlock(&vm->wd_mu);
    }

    if (timed_out || (rc < 0 && saved_err == EINTR)) {
        out_exit->kind = PETARD_EXIT_TIMEOUT;
        return 0;
    }
    if (rc < 0) {
        out_exit->kind = PETARD_EXIT_ERROR;
        out_exit->syndrome = (uint64_t)(uint32_t)saved_err;
        return -saved_err;
    }

#if defined(__x86_64__)
    struct kvm_regs regs;
    memset(&regs, 0, sizeof(regs));
    if (ioctl(vm->vcpu_fd, KVM_GET_REGS, &regs) == 0) {
        out_exit->pc = regs.rip;
        out_exit->sp = regs.rsp;
    }
    if (vm->run->exit_reason == KVM_EXIT_IO && vm->run->io.direction == KVM_EXIT_IO_OUT && vm->run->io.port == 0x051Bu) {
        out_exit->kind = PETARD_EXIT_HYPERCALL;
        out_exit->a0 = regs.rax;
        out_exit->a1 = regs.rdi;
        out_exit->a2 = regs.rsi;
        out_exit->a3 = regs.r9;
        out_exit->a4 = regs.rcx;
        out_exit->a5 = regs.r8;
        return 0;
    }
    if (vm->run->exit_reason == KVM_EXIT_IO && vm->run->io.direction == KVM_EXIT_IO_OUT && vm->run->io.port == 0x051Cu) {
        /* Hardware #PF trap from IDT[14] stub: rax=err_code (bit 4=I/D), rdi=CR2, rsi=faulting RIP */
        out_exit->pc = regs.rsi;
        out_exit->fault_addr = regs.rdi;
        out_exit->syndrome = regs.rax;
        out_exit->kind = (regs.rax & 0x10ULL) ? PETARD_EXIT_INSN_ABORT : PETARD_EXIT_DATA_ABORT;
        return 0;
    }
    if (vm->run->exit_reason == KVM_EXIT_HLT) {
        out_exit->kind = PETARD_EXIT_HALT;
        return 0;
    }
    if (vm->run->exit_reason == KVM_EXIT_MMIO) {
        out_exit->kind = PETARD_EXIT_DATA_ABORT;
        out_exit->fault_addr = vm->run->mmio.phys_addr;
        return 0;
    }
    if (vm->run->exit_reason == KVM_EXIT_SHUTDOWN || vm->run->exit_reason == KVM_EXIT_INTERNAL_ERROR) {
        /* Page fault (#PF -> triple fault with empty IDT): CR2 holds faulting VA.
         * If CR2 == RIP, it is an NX / unmapped instruction fetch fault (InsnAbort). */
        struct kvm_sregs sregs;
        if (ioctl(vm->vcpu_fd, KVM_GET_SREGS, &sregs) == 0) {
            out_exit->fault_addr = sregs.cr2;
            if (sregs.cr2 == regs.rip && regs.rip != 0) {
                out_exit->kind = PETARD_EXIT_INSN_ABORT;
                return 0;
            }
        }
        out_exit->kind = PETARD_EXIT_DATA_ABORT;
        return 0;
    }
#elif defined(__aarch64__)
    (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.pc), &out_exit->pc);
    (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(sp_el1), &out_exit->sp);

    if (vm->run->exit_reason == KVM_EXIT_HYPERCALL) {
        out_exit->kind = PETARD_EXIT_HYPERCALL;
        (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[0]), &out_exit->a0);
        (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[1]), &out_exit->a1);
        (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[2]), &out_exit->a2);
        (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[3]), &out_exit->a3);
        (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[4]), &out_exit->a4);
        (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[5]), &out_exit->a5);
        return 0;
    }
    if (vm->run->exit_reason == KVM_EXIT_MMIO) {
        /* Support MMIO hypercall doorbell at 0xF000 in addition to HVC #0x051B. */
        if (vm->run->mmio.phys_addr == 0x0000F000ULL && vm->run->mmio.is_write) {
            out_exit->kind = PETARD_EXIT_HYPERCALL;
            (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[0]), &out_exit->a0);
            (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[1]), &out_exit->a1);
            (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[2]), &out_exit->a2);
            (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[3]), &out_exit->a3);
            (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[4]), &out_exit->a4);
            (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[5]), &out_exit->a5);
            return 0;
        }
        out_exit->kind = PETARD_EXIT_DATA_ABORT;
        out_exit->fault_addr = vm->run->mmio.phys_addr;
        return 0;
    }
    if (vm->run->exit_reason == KVM_EXIT_SYSTEM_EVENT || vm->run->exit_reason == KVM_EXIT_HLT) {
        out_exit->kind = PETARD_EXIT_HALT;
        return 0;
    }
    if (vm->run->exit_reason == KVM_EXIT_FAIL_ENTRY || vm->run->exit_reason == KVM_EXIT_INTERNAL_ERROR) {
        uint64_t esr = 0, far = 0;
        (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_SYSREG_ESR_EL1, &esr);
        (void)arm64_get_one_reg(vm->vcpu_fd, PETARD_SYSREG_FAR_EL1, &far);
        out_exit->syndrome = esr;
        out_exit->fault_addr = far;
        uint32_t ec = (uint32_t)((esr >> 26) & 0x3FULL);
        if (ec == 0x20u || ec == 0x21u) out_exit->kind = PETARD_EXIT_INSN_ABORT;
        else if (ec == 0x24u || ec == 0x25u) out_exit->kind = PETARD_EXIT_DATA_ABORT;
        else out_exit->kind = PETARD_EXIT_ILLEGAL_INSN;
        return 0;
    }
#endif
    out_exit->kind = PETARD_EXIT_UNKNOWN;
    out_exit->syndrome = vm->run->exit_reason;
    return 0;
}

int32_t petard_hv_save_vcpu(uint64_t handle, petard_vcpu_state_t *out_state) {
    if (!handle || !out_state) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    memset(out_state, 0, sizeof(*out_state));
#if defined(__x86_64__)
    struct kvm_regs r;
    if (ioctl(vm->vcpu_fd, KVM_GET_REGS, &r) < 0) return -errno;
    out_state->pc = r.rip; out_state->sp = r.rsp; out_state->pstate = r.rflags;
    out_state->gprs[0] = r.rax; out_state->gprs[1] = r.rbx; out_state->gprs[2] = r.rcx; out_state->gprs[3] = r.rdx;
    out_state->gprs[4] = r.rsi; out_state->gprs[5] = r.rdi; out_state->gprs[6] = r.rbp; out_state->gprs[7] = r.r8;
    out_state->gprs[8] = r.r9;  out_state->gprs[9] = r.r10; out_state->gprs[10] = r.r11; out_state->gprs[11] = r.r12;
    out_state->gprs[12] = r.r13; out_state->gprs[13] = r.r14; out_state->gprs[14] = r.r15;
    return 0;
#elif defined(__aarch64__)
    int rc = arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.pc), &out_state->pc);
    if (rc < 0) return rc;
    rc = arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(sp_el1), &out_state->sp);
    if (rc < 0) return rc;
    rc = arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.pstate), &out_state->pstate);
    if (rc < 0) return rc;
    for (uint32_t i = 0; i <= 30; i++) {
        rc = arm64_get_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[i]), &out_state->gprs[i]);
        if (rc < 0) return rc;
    }
    return 0;
#else
    (void)vm;
    return -ENOSYS;
#endif
}

int32_t petard_hv_restore_vcpu(uint64_t handle, const petard_vcpu_state_t *state) {
    if (!handle || !state) return -EINVAL;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
#if defined(__x86_64__)
    struct kvm_regs r;
    memset(&r, 0, sizeof(r));
    r.rip = state->pc; r.rsp = state->sp; r.rflags = state->pstate;
    r.rax = state->gprs[0]; r.rbx = state->gprs[1]; r.rcx = state->gprs[2]; r.rdx = state->gprs[3];
    r.rsi = state->gprs[4]; r.rdi = state->gprs[5]; r.rbp = state->gprs[6]; r.r8  = state->gprs[7];
    r.r9  = state->gprs[8]; r.r10 = state->gprs[9]; r.r11 = state->gprs[10]; r.r12 = state->gprs[11];
    r.r13 = state->gprs[12]; r.r14 = state->gprs[13]; r.r15 = state->gprs[14];
    return (ioctl(vm->vcpu_fd, KVM_SET_REGS, &r) < 0) ? -errno : 0;
#elif defined(__aarch64__)
    int rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.pc), state->pc);
    if (rc < 0) return rc;
    rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(sp_el1), state->sp);
    if (rc < 0) return rc;
    rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.pstate), state->pstate);
    if (rc < 0) return rc;
    for (uint32_t i = 0; i <= 30; i++) {
        rc = arm64_set_one_reg(vm->vcpu_fd, PETARD_ARM64_CORE_REG(regs.regs[i]), state->gprs[i]);
        if (rc < 0) return rc;
    }
    return 0;
#else
    (void)vm;
    return -ENOSYS;
#endif
}

uint64_t petard_hv_snapshot_ram_size(uint64_t handle) {
    if (!handle) return 0;
    petard_vm_t *vm = (petard_vm_t *)(uintptr_t)handle;
    uint64_t total = 0;
    for (uint32_t i = 0; i < vm->num_regions; i++) {
        if (vm->regions[i].perms & PETARD_MEM_WRITE) total += vm->regions[i].size;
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
    int all_ok = 1;
    for (uint32_t i = 0; i < vm->num_regions; i++) {
        petard_region_t *reg = &vm->regions[i];
        if (reg->perms & PETARD_MEM_WRITE) {
            memcpy(dst + off, reg->host_ptr, reg->size);
            off += reg->size;
            total_pages += reg->num_pages;
            if (reg->kvm_dirty_bitmap && reg->host_dirty_bitmap) {
                memset(reg->host_dirty_bitmap, 0, reg->bitmap_words * sizeof(uint64_t));
                struct kvm_dirty_log dlog;
                memset(&dlog, 0, sizeof(dlog));
                dlog.slot = reg->slot;
                dlog.dirty_bitmap = reg->kvm_dirty_bitmap;
                if (ioctl(vm->vm_fd, KVM_GET_DIRTY_LOG, &dlog) < 0) {
                    all_ok = 0;
                }
            } else {
                all_ok = 0;
            }
        }
    }
    vm->dirty_stats.total_pages = total_pages;
    vm->dirty_tracking_armed = (all_ok && total_pages > 0) ? 1 : 0;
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
            struct kvm_dirty_log dlog;
            memset(&dlog, 0, sizeof(dlog));
            dlog.slot = reg->slot;
            dlog.dirty_bitmap = reg->kvm_dirty_bitmap;
            if (ioctl(vm->vm_fd, KVM_GET_DIRTY_LOG, &dlog) < 0) {
                memcpy(reg->host_ptr, src + off, reg->size);
                memset(reg->host_dirty_bitmap, 0, reg->bitmap_words * sizeof(uint64_t));
                dirty_pages += reg->num_pages;
            } else {
                for (uint64_t w = 0; w < reg->bitmap_words; w++) {
                    uint64_t bits = reg->kvm_dirty_bitmap[w] | reg->host_dirty_bitmap[w];
                    reg->host_dirty_bitmap[w] = 0;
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
