#include "petard_guest.h"

/* Hostile 7: Attempt to flood host stdout past policy output cap. */
void petard_entry(const petard_boot_info_t *boot) {
    uint8_t *buf = (uint8_t *)(uintptr_t)boot->heap_start;
    for (int i = 0; i < 4096; i++) buf[i] = 'A';
    for (int i = 0; i < 1000; i++) {
        petard_write_out(buf, 4096);
    }
    petard_exit(0);
}
