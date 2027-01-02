// Fixture G3 "fd-exec-helper": ELF estatico minimo para testar FD_CLOEXEC.
// Oráculo: fd 20 deve continuar aberto (sem CLOEXEC), fd 21 e fd 22 devem
// estar fechados (EBADF) depois do execve. Sai 77 se correto, 70 se nao.
    .text
    .globl _start
_start:
    mov x8, #25          // fcntl
    mov x0, #20
    mov x1, #1           // F_GETFD
    mov x2, #0
    svc #0
    cmp x0, #0
    b.ne .Lfail          // esperado 0 (aberto e sem CLOEXEC)
    mov x8, #25
    mov x0, #21
    mov x1, #1
    mov x2, #0
    svc #0
    cmp x0, #0
    b.ge .Lfail          // esperado negativo
    mov x8, #25
    mov x0, #22
    mov x1, #1
    mov x2, #0
    svc #0
    cmp x0, #0
    b.ge .Lfail
    mov x8, #94          // exit_group
    mov x0, #77
    svc #0
.Lfail:
    mov x8, #94
    mov x0, #70
    svc #0
