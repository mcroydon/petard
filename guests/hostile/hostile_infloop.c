#include "petard_guest.h"

/* Hostile 1: Infinite CPU burn — must be killed by hardware watchdog timeout. */
void petard_entry(const petard_boot_info_t *boot) {
    (void)boot;
    volatile uint64_t x = 0;
    for (;;) {
        x++;
    }
}
