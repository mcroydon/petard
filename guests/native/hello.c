#include "petard_guest.h"

void petard_entry(const petard_boot_info_t *boot) {
    (void)boot;
    petard_print("hello from petard hardware microVM!\n");
    petard_exit(0);
}
