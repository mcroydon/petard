/* Freestanding Linux ELF64 linker script for Petard guests.
 * Places every PT_LOAD segment at >= 0x20000 on distinct 16 KB (0x4000) boundaries
 * with strict hardware W^X separation:
 *   - text   (R-X, FLAGS=5) at 0x20000
 *   - rodata (R--, FLAGS=4) at next 16 KB page
 *   - data   (RW-, FLAGS=6) at next 16 KB page
 */
ENTRY(petard_entry)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x20000;

    .text : ALIGN(0x4000) {
        *(.text .text.*)
    } :text

    . = ALIGN(0x4000);
    .rodata : ALIGN(0x4000) {
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(0x4000);
    .data : ALIGN(0x4000) {
        *(.data .data.*)
    } :data

    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
    }
}
