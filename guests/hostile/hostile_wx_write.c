#include "petard_guest.h"

/* Hostile 4: Attempt to overwrite R-X code page (tests hardware stage-2 W^X). */
void petard_entry(const petard_boot_info_t *boot) {
    (void)boot;
    volatile uint32_t *code = (volatile uint32_t *)(uintptr_t)&petard_entry;
    *code = 0xD503201Fu; /* NOP */
    petard_exit(0);
}
