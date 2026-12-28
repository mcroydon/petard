#include "petard_guest.h"

void petard_entry(const petard_boot_info_t *boot) {
    uint64_t ts = 0;
    petard_host_call(PETARD_FN_CLOCK_NS, 0, 0, &ts, sizeof(ts));
    uint8_t rnd[16];
    for (int i = 0; i < 16; i++) rnd[i] = 0;
    petard_host_call(PETARD_FN_RANDOM_BYTES, 0, 0, rnd, sizeof(rnd));

    static const char HEX[] = "0123456789abcdef";
    char out[64];
    int p = 0;
    out[p++] = 'o'; out[p++] = 'k'; out[p++] = ':';
    out[p++] = (ts > 0) ? '1' : '0';
    out[p++] = ':';
    for (int i = 0; i < 16; i++) {
        out[p++] = HEX[(rnd[i] >> 4) & 0xf];
        out[p++] = HEX[rnd[i] & 0xf];
    }
    out[p++] = '\n';
    (void)boot;
    petard_write_out(out, (uint64_t)p);
    petard_exit(0);
}
