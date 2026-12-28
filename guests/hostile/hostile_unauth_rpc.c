#include "petard_guest.h"

/* Hostile 8: Invoke unauthorized host RPC (RANDOM_BYTES under default-deny). */
void petard_entry(const petard_boot_info_t *boot) {
    uint8_t *buf = (uint8_t *)(uintptr_t)boot->heap_start;
    petard_host_call(PETARD_FN_RANDOM_BYTES, 0, 0, buf, 32);
    petard_exit(0);
}
