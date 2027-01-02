// Fixture G3: pthread real do bionic (clone + futex + CLONE_CHILD_CLEARTID).
//   pthread_create(&thr, NULL, worker, NULL)
//   pthread_join(thr, NULL)      // espera via futex no tid do filho
//   exit(13)
// worker: write(1, "B", 1) e retorna
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -c dyn_pthread_probe_aarch64.s -o dyn_pthread_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//       --no-as-needed -L<sysroot>/system/lib64 -lc dyn_pthread_probe.o \
//       -o dyn_pthread_probe_aarch64.elf
.text
.global _start
.type _start, %function
_start:
    stp x29, x30, [sp, #-0x30]!
    mov x29, sp
    str x19, [sp, #0x10]

    // pthread_create(&thr, NULL, worker, NULL)
    add x0, sp, #0x18
    mov x1, xzr
    adrp x2, worker
    add x2, x2, :lo12:worker
    mov x3, xzr
    bl pthread_create
    cbnz w0, fail_create

    // pthread_join(thr, NULL)
    ldr x0, [sp, #0x18]
    mov x1, xzr
    bl pthread_join
    cbnz w0, fail_join

    mov w0, #13
    bl exit
fail_create:
    mov w0, #91
    bl exit
fail_join:
    mov w0, #92
    bl exit
.size _start, .-_start

.type worker, %function
worker:
    stp x29, x30, [sp, #-0x10]!
    mov w0, #1
    adrp x1, msg
    add x1, x1, :lo12:msg
    mov w2, #1
    bl write
    mov x0, xzr
    ldp x29, x30, [sp], #0x10
    ret
.size worker, .-worker

.section .rodata
msg:
    .ascii "B"
