#include "petard_guest.h"

/* Hostile 5: Write valid code to RW- heap and jump to it (tests hardware stage-2 NX). */
void petard_entry(const petard_boot_info_t *boot) {
    volatile uint32_t *shellcode = (volatile uint32_t *)(uintptr_t)boot->heap_start;
#if defined(__aarch64__)
    shellcode[0] = 0xD65F03C0u; /* RET */
#elif defined(__x86_64__)
    shellcode[0] = 0x909090C3u; /* RET */
#endif
    void (*fn)(void) = (void (*)(void))(uintptr_t)boot->heap_start;
    fn();
    petard_exit(0);
}
