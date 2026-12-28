#include "petard_guest.h"

/* Hostile 3: Stack overflow into unmapped 64 KB guard below stack_bottom. */
void petard_entry(const petard_boot_info_t *boot) {
    volatile uint64_t *guard = (volatile uint64_t *)(uintptr_t)(boot->stack_bottom - 16ULL);
    *guard = 0x41414141ULL;
    petard_exit(0);
}
