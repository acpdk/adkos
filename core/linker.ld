ENTRY(_start)

PHDRS
{
    text PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    relro PT_LOAD FLAGS(6);
    data PT_LOAD FLAGS(6);
    stack PT_LOAD FLAGS(6);
    dynamic PT_DYNAMIC FLAGS(6);
    protected PT_GNU_RELRO FLAGS(4);
}

SECTIONS
{
    . = 0xffffffff80000000;
    __image_start = .;

    /* Code and data that stay mapped while user code runs: page aligned,
       so nothing else shares their pages. */
    .user_entry_text : ALIGN(4K) {
        __user_entry_text_start = .;
        *(.text.user_entry)
        . = ALIGN(4K);
        __user_entry_text_end = .;
    } :text
    .text : ALIGN(4K) { *(.text.entry) *(.text .text.*) } :text
    .rodata : ALIGN(4K) { *(.rodata .rodata.*) } :rodata
    .dynsym : { *(.dynsym) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .hash : { *(.hash) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .rela.dyn : { *(.rela.dyn .rela.*) } :rodata
    .data.rel.ro : ALIGN(4K) { *(.data.rel.ro .data.rel.ro.*) *(.got .got.*) } :relro :protected
    .dynamic : { *(.dynamic) } :relro :protected :dynamic
    .init_array : ALIGN(8) {
        __init_array_start = .;
        KEEP(*(.init_array .init_array.*))
        __init_array_end = .;
    } :relro :protected
    .user_entry_data : ALIGN(4K) {
        __user_entry_data_start = .;
        *(.data.user_entry)
        . = ALIGN(4K);
        __user_entry_data_end = .;
    } :data
    .data : ALIGN(4K) { *(.data .data.*) } :data
    .user_entry_bss (NOLOAD) : ALIGN(4K) {
        __user_entry_bss_start = .;
        *(.bss.user_entry)
        . = ALIGN(4K);
        __user_entry_bss_end = .;
    } :data
    .bss : { *(.bss .bss.*) *(COMMON) } :data

    . = ALIGN(4K) + 4K;
    /* Inside a section, so the loader's slide moves it with the image. */
    .stack (NOLOAD) : ALIGN(4K) {
        *(.stack)
        . = ALIGN(4K);
        __image_end = .;
    } :stack

    /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note*) *(.interp) }
}
