#include "petard_guest.h"

/* Hostile 2: Null-pointer dereference into unmapped 64 KB null guard (0x0). */
void petard_entry(const petard_boot_info_t *boot) {
    (void)boot;
    volatile uint64_t *p = (volatile uint64_t *)0x10ULL;
    uint64_t v = *p;
    petard_exit(v);
}
