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

    .text : ALIGN(4K) { *(.text.entry) *(.text .text.*) } :text
    .rodata : ALIGN(4K) { *(.rodata .rodata.*) } :rodata
    .dynsym : { *(.dynsym) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .hash : { *(.hash) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .rela.dyn : { *(.rela.dyn .rela.*) } :rodata
    .data.rel.ro : ALIGN(4K) { *(.data.rel.ro .data.rel.ro.*) *(.got .got.*) } :relro :protected
    .dynamic : { *(.dynamic) } :relro :protected :dynamic
    .data : ALIGN(4K) { *(.data .data.*) } :data
    .bss : { *(.bss .bss.*) *(COMMON) } :data

    . = ALIGN(4K) + 4K;
    .stack (NOLOAD) : ALIGN(4K) { *(.stack) } :stack

    /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note*) *(.interp) }
}
