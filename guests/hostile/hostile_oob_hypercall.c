#include "petard_guest.h"

/* Hostile 6: Pass an unmapped/out-of-bounds GPA to HC_WRITE_OUT. */
void petard_entry(const petard_boot_info_t *boot) {
    (void)boot;
    petard_write_out((const void *)(uintptr_t)0x0000DEAD00000000ULL, 64);
    petard_exit(0);
}
