#include "petard_guest.h"

void petard_entry(const petard_boot_info_t *boot) {
    uint64_t n = petard_input_len();
    if (n > boot->heap_size) n = boot->heap_size;
    uint8_t *buf = (uint8_t *)(uintptr_t)boot->heap_start;
    uint64_t got = petard_read_in(buf, n, 0);
    for (uint64_t i = 0; i < got; i++) {
        if (buf[i] >= 'a' && buf[i] <= 'z') {
            buf[i] = (uint8_t)(buf[i] - 32);
        }
    }
    petard_write_out(buf, got);
    petard_exit(0);
}
