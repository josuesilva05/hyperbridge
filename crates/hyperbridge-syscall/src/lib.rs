//! Serviço mínimo de syscalls Linux/Android AArch64 (G1/G3 inicial).
//!
//! G1: `write`/`exit` + identidade de processo/thread + `brk`/`uname`/
//! `getrandom`. G3 (em andamento): subconjunto de arquivo/memória para o
//! `linker64` do AOSP — `openat`/`read`/`pread64`/`close`/`lseek`/`fstat`/
//! `newfstatat`/`readlinkat` sobre um sysroot host (`/system/...`), e
//! `mmap`/`munmap`/`mprotect` no `GuestMemory`. Syscall desconhecida
//! responde `-ENOSYS` e fica registrada em `unsupported` — nunca derruba a
//! thread em silêncio.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::rc::Rc;

use hyperbridge_core::{
    GuestCpuContext, GuestThreadId, HostCallRequest, HostError, PendingOpId, SyscallRequest,
};
use hyperbridge_dispatcher::{
    ExitServices, HostCallDisposition, MemoryFaultAction, SyscallDisposition,
};
use hyperbridge_memory::{GuestMemory, PageProtection, SharedPage, PAGE_SIZE};

/// `svc #1` — HLE de libs de vendor (proposta §3.5). Id 1: `log(ptr, len)`
/// lê `len` bytes da memória guest e anexa a `MinimalKernel::hle_logs`.
pub const HLE_HOST_LOG: u32 = 1;

// Números da ABI Linux aarch64 (asm-generic/unistd.h).
pub const NR_GETCWD: u64 = 17;
pub const NR_EVENTFD2: u64 = 19;
pub const NR_EPOLL_CREATE1: u64 = 20;
pub const NR_EPOLL_CTL: u64 = 21;
pub const NR_EPOLL_PWAIT: u64 = 22;
pub const NR_DUP: u64 = 23;
pub const NR_DUP3: u64 = 24;
pub const NR_FCNTL: u64 = 25;
pub const NR_IOCTL: u64 = 29;
pub const NR_STATFS: u64 = 43;
pub const NR_FSTATFS: u64 = 44;
pub const NR_FACCESSAT: u64 = 48;
pub const NR_CHDIR: u64 = 49;
pub const NR_FCHDIR: u64 = 50;
pub const NR_OPENAT: u64 = 56;
pub const NR_PIPE2: u64 = 59;
pub const NR_PPOLL: u64 = 73;
pub const NR_CLOSE: u64 = 57;
pub const NR_SIGNALFD4: u64 = 74;
pub const NR_TIMERFD_CREATE: u64 = 85;
pub const NR_TIMERFD_SETTIME: u64 = 86;
pub const NR_TIMERFD_GETTIME: u64 = 87;
pub const NR_GETDENTS64: u64 = 61;
pub const NR_LSEEK: u64 = 62;
pub const NR_READ: u64 = 63;
pub const NR_WRITE: u64 = 64;
pub const NR_WRITEV: u64 = 66;
pub const NR_PREAD64: u64 = 67;
pub const NR_PWRITE64: u64 = 68;
pub const NR_SENDFILE: u64 = 71;
pub const NR_VMSPLICE: u64 = 75;
pub const NR_SPLICE: u64 = 76;
pub const NR_TEE: u64 = 77;
pub const NR_READLINKAT: u64 = 78;
pub const NR_NEWFSTATAT: u64 = 79;
pub const NR_FSTAT: u64 = 80;
pub const NR_EXIT: u64 = 93;
pub const NR_EXIT_GROUP: u64 = 94;
pub const NR_SET_TID_ADDRESS: u64 = 96;
pub const NR_WAITID: u64 = 95;
pub const NR_FUTEX: u64 = 98;
pub const NR_SET_ROBUST_LIST: u64 = 99;
pub const NR_GET_ROBUST_LIST: u64 = 100;
pub const NR_NANOSLEEP: u64 = 101;
pub const NR_CLOCK_GETTIME: u64 = 113;
pub const NR_CLOCK_GETRES: u64 = 114;
pub const NR_CLOCK_NANOSLEEP: u64 = 115;
pub const NR_SCHED_GETSCHEDULER: u64 = 120;
pub const NR_SCHED_GETAFFINITY: u64 = 123;
pub const NR_SCHED_YIELD: u64 = 124;
pub const NR_SCHED_SETSCHEDULER: u64 = 119;
pub const NR_SCHED_GETPARAM: u64 = 121;
pub const NR_KILL: u64 = 129;
pub const NR_TKILL: u64 = 130;
pub const NR_TGKILL: u64 = 131;
pub const NR_SIGALTSTACK: u64 = 132;
pub const NR_RT_SIGSUSPEND: u64 = 133;
pub const NR_RT_SIGACTION: u64 = 134;
pub const NR_RT_SIGPROCMASK: u64 = 135;
pub const NR_RT_SIGPENDING: u64 = 136;
pub const NR_RT_SIGTIMEDWAIT: u64 = 137;
pub const NR_RT_SIGQUEUEINFO: u64 = 138;
pub const NR_RT_TGSIGQUEUEINFO: u64 = 240;
pub const NR_RT_SIGRETURN: u64 = 139;
pub const NR_SOCKET: u64 = 198;
pub const NR_SOCKETPAIR: u64 = 199;
pub const NR_SENDTO: u64 = 206;
pub const NR_RECVFROM: u64 = 207;
pub const NR_SENDMSG: u64 = 211;
pub const NR_RECVMSG: u64 = 212;
pub const NR_SETSOCKOPT: u64 = 208;
pub const NR_GETSOCKOPT: u64 = 209;
pub const NR_SHUTDOWN: u64 = 210;
pub const NR_BIND: u64 = 200;
pub const NR_LISTEN: u64 = 201;
pub const NR_ACCEPT: u64 = 202;
pub const NR_CONNECT: u64 = 203;
pub const NR_GETSOCKNAME: u64 = 204;
pub const NR_GETPEERNAME: u64 = 205;
pub const NR_ACCEPT4: u64 = 242;
pub const NR_UNAME: u64 = 160;
pub const NR_PRCTL: u64 = 167;
pub const NR_GETRUSAGE: u64 = 165;
pub const NR_GETCPU: u64 = 168;
pub const NR_MEMFD_CREATE: u64 = 279;
pub const NR_RSEQ: u64 = 293;
pub const NR_SYSINFO: u64 = 179;
pub const NR_GETTIMEOFDAY: u64 = 169;
pub const NR_SETPGID: u64 = 154;
pub const NR_GETPGID: u64 = 155;
pub const NR_GETSID: u64 = 156;
pub const NR_SETSID: u64 = 157;
pub const NR_GETRLIMIT: u64 = 163;
pub const NR_SETRLIMIT: u64 = 164;
pub const NR_UMASK: u64 = 166;
pub const NR_GETPID: u64 = 172;
pub const NR_GETPPID: u64 = 173;
pub const NR_GETUID: u64 = 174;
pub const NR_GETEUID: u64 = 175;
pub const NR_GETGID: u64 = 176;
pub const NR_GETEGID: u64 = 177;
pub const NR_GETTID: u64 = 178;
pub const NR_BRK: u64 = 214;
pub const NR_MUNMAP: u64 = 215;
pub const NR_CLONE: u64 = 220;
pub const NR_EXECVE: u64 = 221;
pub const NR_MKDIRAT: u64 = 34;
pub const NR_UNLINKAT: u64 = 35;
pub const NR_RENAMEAT: u64 = 38;
pub const NR_TRUNCATE: u64 = 45;
pub const NR_FTRUNCATE: u64 = 46;
pub const NR_FALLOCATE: u64 = 47;
pub const NR_FCHMOD: u64 = 52;
pub const NR_FCHMODAT: u64 = 53;
pub const NR_FSYNC: u64 = 82;
pub const NR_FDATASYNC: u64 = 83;
pub const NR_SYNC_FILE_RANGE: u64 = 84;
pub const NR_SYNC: u64 = 81;
pub const NR_RENAMEAT2: u64 = 276;
pub const NR_WAIT4: u64 = 260;
pub const NR_MREMAP: u64 = 216;
pub const NR_MMAP: u64 = 222;
pub const NR_MPROTECT: u64 = 226;
pub const NR_PRLIMIT64: u64 = 261;
pub const NR_GETRANDOM: u64 = 278;
pub const NR_STATX: u64 = 291;
pub const NR_MSYNC: u64 = 227;
pub const NR_MLOCK: u64 = 228;
pub const NR_MUNLOCK: u64 = 229;
pub const NR_MLOCKALL: u64 = 230;
pub const NR_MUNLOCKALL: u64 = 231;
pub const NR_MINCORE: u64 = 232;
pub const NR_MADVISE: u64 = 233;
pub const NR_MEMBARRIER: u64 = 283;

// Erros como retorno negativo (x0 = -errno).
pub const ENOENT: u64 = 2;
pub const ENOEXEC: u64 = 8;
pub const ECHILD: u64 = 10;
pub const ESRCH: u64 = 3;
pub const EINTR: u64 = 4;
pub const EIO: u64 = 5;
pub const EBADF: u64 = 9;
pub const EAGAIN: u64 = 11;
pub const EEXIST: u64 = 17;
pub const ENOMEM: u64 = 12;
pub const EOPNOTSUPP: u64 = 95;
pub const EACCES: u64 = 13;
pub const EFAULT: u64 = 14;
pub const ENOTDIR: u64 = 20;
pub const EINVAL: u64 = 22;
pub const ENOTTY: u64 = 25;
pub const ESPIPE: u64 = 29;
pub const ENOSYS: u64 = 38;
pub const ENOTSOCK: u64 = 88;
pub const EMSGSIZE: u64 = 90;
pub const EAFNOSUPPORT: u64 = 97;
pub const EPROTONOSUPPORT: u64 = 93;
pub const EADDRINUSE: u64 = 98;
pub const EADDRNOTAVAIL: u64 = 99;
pub const EHOSTUNREACH: u64 = 113;
pub const ENOTCONN: u64 = 107;
pub const ECONNREFUSED: u64 = 111;
pub const EDESTADDRREQ: u64 = 89;
pub const EISCONN: u64 = 106;
pub const EPIPE: u64 = 32;
pub const ETIMEDOUT: u64 = 110;
pub const EDEADLK: u64 = 35;
pub const EOWNERDEAD: u64 = 130;
pub const ENOTRECOVERABLE: u64 = 131;
pub const ENOTEMPTY: u64 = 39;
pub const EPERM: u64 = 1;

const AT_FDCWD: u64 = (-100i64) as u64;
const MAX_IO_BYTES: usize = 1 << 20;
const MAX_PATH: usize = 512;
const UTS_FIELD_LEN: usize = 65;
const UTS_ENTRIES: [&str; 6] = ["Linux", "hyperbridge", "5.10.0", "#1", "aarch64", "(none)"];
const BRK_LIMIT: u64 = 0x7000_0000;
/// Faixa de endereços que o `mmap` usa (abaixo do espaço de 1 GiB da page
/// table do `DynarmicExecutor`).
const MMAP_START: u64 = 0x2000_0000;
const MMAP_LIMIT: u64 = 0x4000_0000;
/// Arena de reservas grandes PROT_NONE (ex.: região primária do scudo pede
/// 8,25 GiB). Coberta pela page table de 16 GiB (bits=34) do executor.
const RESERVE_START: u64 = 0x1_0000_0000;
const RESERVE_LIMIT: u64 = 0x4_0000_0000;
/// Reservas PROT_NONE gigantes (ex.: CFI shadow do linker, 128 GiB): só o
/// prefixo ativo precisa caber na janela de 16 GiB da page table (páginas
/// são materializadas sob demanda). Cada reserva gigante ganha uma janela
/// própria de 64 MiB a partir de 2 GiB.
const HUGE_START: u64 = 0x8000_0000;
const HUGE_STRIDE: u64 = 0x0400_0000;
/// Bias do executável principal `ET_DYN` (PIE) carregado por `execve`.
/// Fica entre as reservas e a faixa do `mmap` (0x2000_0000..0x4000_0000).
const EXEC_MAIN_BIAS: u64 = 0x1000_0000;
/// Bias do interpretador (`PT_INTERP`, ex.: `/system/bin/linker64`) em
/// `execve` dinâmico; precisa ser != 0 pois `AT_BASE == 0` faz o bionic
/// interpretar "linker executado sozinho".
const EXEC_LINKER_BIAS: u64 = 0x3000_0000;

/// Conteúdo sintético de `/proc/self/limits`.
const PROC_LIMITS: &str =
    "Limit                     Soft Limit           Hard Limit           Units     \n\
Max cpu time              unlimited            unlimited            seconds   \n\
Max file size             unlimited            unlimited            bytes     \n\
Max data size             unlimited            unlimited            bytes     \n\
Max stack size            8388608              unlimited            bytes     \n\
Max core file size        0                    unlimited            bytes     \n\
Max resident set          unlimited            unlimited            bytes     \n\
Max processes             unlimited            unlimited            processes \n\
Max open files            32768                32768                files     \n\
Max locked memory         67108864             67108864             bytes     \n\
Max address space         unlimited            unlimited            bytes     \n\
Max file locks            unlimited            unlimited            locks     \n\
Max pending signals       15447                15447                signals   \n\
Max msgqueue size         819200               819200               bytes     \n\
Max nice priority         40                   40                             \n\
Max realtime priority     0                    0                              \n\
Max realtime timeout      unlimited            unlimited            us        \n";
const STAT_SIZE: usize = 128;
const PAGE_MASK: u64 = PAGE_SIZE - 1;
/// Capacidade do buffer de um pipe (estilo Linux: 64 KiB).
const PIPE_CAP: usize = 65536;
/// `O_NONBLOCK` do Linux (arm64).
const O_NONBLOCK: u64 = 0o4000;
const O_CLOEXEC: u64 = 0o2000000;
/// Eventos de poll (Linux).
const POLLIN: u16 = 0x1;
const POLLOUT: u16 = 0x4;
const POLLERR: u16 = 0x8;
const POLLHUP: u16 = 0x10;
const POLLNVAL: u16 = 0x20;
/// `EFD_SEMAPHORE` / `EFD_NONBLOCK` do eventfd2.
const EFD_SEMAPHORE: u64 = 1;
const EFD_NONBLOCK: u64 = O_NONBLOCK;

#[derive(Debug, Clone, Copy, Default)]
struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
}

/// Magic no início do frame de sinal na pilha do guest (`"HBSIGFRM"`).
const SIG_FRAME_MAGIC: u64 = 0x4842_5349_4746_524D;
const SIG_FRAME_SIZE: u64 = 0x1400;
/// Offsets dentro do frame de sinal (a partir do SP do frame).
/// 0x000..0x200: contexto compacto do kernel (magic, regs, sp, pc, pcl,
/// fpcr/fpsr); 0x180..0x200: `siginfo_t`; 0x200..0x13D0: `ucontext_t` do
/// bionic/Linux arm64 (`uc_mcontext` em +176; mcontext: fault_address +0,
/// regs[31] +8, sp +256, pc +264, pstate +272, fpsimd em __reserved +288).
const SIG_UCONTEXT_OFF: u64 = 0x200;
const SIG_UCONTEXT_MCONTEXT: usize = 176;
const SIG_UCONTEXT_SIZE: usize = 4560;
const FPSIMD_MAGIC: u32 = 0x4650_8001;
const FPSIMD_CONTEXT_SIZE: u32 = 0x210;
/// `SA_ONSTACK`: entrega na pilha alternativa (`sigaltstack`).
const SA_ONSTACK: u64 = 0x0800_0000;
/// Flags de `stack_t`.
const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;

const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

/// Época do `CLOCK_REALTIME` (segundos desde 1970): 2023-11-14T22:13:20Z.
const REALTIME_BASE_SECS: u64 = 1_700_000_000;
/// `FUTEX_WAIT_BITSET` com `FUTEX_CLOCK_REALTIME` (bit 8 do op).
const FUTEX_CLOCK_REALTIME: u64 = 0x100;
/// Bitset do Linux que casa com qualquer bit (`FUTEX_BITSET_MATCH_ANY`).
const FUTEX_BITSET_MATCH_ANY: u32 = u32::MAX;
/// Bits da palavra de um futex PI no guest (uapi linux/futex.h).
const FUTEX_WAITERS: u32 = 0x8000_0000;
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
const FUTEX_TID_MASK: u32 = 0x3FFF_FFFF;

/// Estado de um pipe anônimo (`pipe2`): buffer, contagem de pontas abertas
/// e waiters bloqueados (tids lógicos, FIFO).
#[derive(Debug, Default)]
struct PipeState {
    buf: VecDeque<u8>,
    writers: usize,
    readers: usize,
    read_waiters: Vec<u64>,
    write_waiters: Vec<u64>,
}

/// Thread bloqueada em `FUTEX_LOCK_PI` num endereço.
#[derive(Debug, Clone, Copy)]
struct PiWaiter {
    logical: u64,
    deadline_ns: Option<u64>,
}

/// Thread bloqueada em `rt_sigtimedwait`: conjunto de sinais, destino do
/// `siginfo_t` e deadline (ns monotônicos; `None` = infinito).
#[derive(Debug)]
struct SigWaitWaiter {
    logical: u64,
    set: u64,
    info_ptr: u64,
    deadline_ns: Option<u64>,
}

/// Destino de um `recvmsg` (scatter pelos iovecs + controle no msghdr).
#[derive(Debug, Clone)]
struct RecvMsgTarget {
    logical: u64,
    msg_ptr: u64,
    iovs: Vec<(u64, u64)>,
    /// Canal (pipe) de onde vem o controle `SCM_RIGHTS` pendente.
    chan: u64,
}

/// `splice` bloqueado aguardando dados na origem (pipe vazio) ou espaço no
/// destino (pipe cheio). Avaliado de novo quando qualquer pipe muda.
#[derive(Debug, Clone)]
struct PendingSplice {
    fd_in: u64,
    fd_out: u64,
    off_in_ptr: u64,
    off_out_ptr: u64,
    len: usize,
    explicit_in: Option<u64>,
    explicit_out: Option<u64>,
}

/// `tee` bloqueado aguardando dados na origem ou espaço no destino.
#[derive(Debug, Clone)]
struct PendingTee {
    fd_in: u64,
    fd_out: u64,
    len: usize,
}

/// `vmsplice` bloqueado: dados já copiados para o pipe (iovecs→pipe) ou
/// iovecs de destino à espera de dados do pipe (pipe→iovecs).
#[derive(Debug, Clone)]
enum PendingVmSplice {
    ToPipe {
        pipe_id: u64,
        data: Vec<u8>,
    },
    FromPipe {
        pipe_id: u64,
        iovecs: Vec<(u64, usize)>,
    },
}

/// Operação de pipe bloqueada, por tid lógico.
#[derive(Debug)]
enum PendingPipeOp {
    Read {
        buf: u64,
        count: usize,
        /// Leitura de datagrama (socket SOCK_DGRAM): buffer tem frames
        /// `[len u32][payload]`.
        framed: bool,
        /// Se for `recvmsg`: entrega espalhada nos iovecs + controle.
        msg: Option<RecvMsgTarget>,
    },
    Write {
        remaining: Vec<u8>,
        done: usize,
    },
}

/// Estado de um eventfd (`eventfd2`).
#[derive(Debug, Default)]
struct EventfdState {
    counter: u64,
    semaphore: bool,
    waiters: Vec<u64>,
    writers: Vec<u64>,
}

/// Operação bloqueada em eventfd.
#[derive(Debug)]
enum PendingEventfdOp {
    Read { buf: u64 },
    Write { value: u64 },
}

/// Instância de `signalfd4`: máscara de sinais observados e leitores
/// bloqueados (tid lógico + buffer guest onde escrever o `signalfd_siginfo`).
#[derive(Debug, Default)]
struct SignalfdState {
    mask: u64,
    waiters: Vec<SignalfdWaiter>,
    refs: usize,
}

#[derive(Debug, Clone, Copy)]
struct SignalfdWaiter {
    logical: u64,
    buf: u64,
}

/// Instância de `timerfd_create`: relógio, próxima expiração (ns
/// monotônicos), intervalo, contador de expirações ainda não lidas e
/// leitores bloqueados.
#[derive(Debug, Default)]
struct TimerfdState {
    clockid: u64,
    next_expiry: Option<u64>,
    interval_ns: u64,
    ticks: u64,
    waiters: Vec<TimerfdWaiter>,
    refs: usize,
}

#[derive(Debug, Clone, Copy)]
struct TimerfdWaiter {
    logical: u64,
    buf: u64,
}

/// Thread bloqueada em `ppoll`/`poll`: array `pollfd` do guest + deadline.
#[derive(Debug)]
struct PollWaiter {
    logical: u64,
    fds_ptr: u64,
    fds: Vec<(i64, u16)>,
    deadline_ns: Option<u64>,
}

/// Instância de epoll (`epoll_create1`): interesse (fd -> (events, data)) e
/// threads bloqueadas em `epoll_pwait`.
#[derive(Debug, Default)]
struct EpollState {
    items: BTreeMap<u64, (u32, u64)>,
    waiters: Vec<EpollWaiter>,
    /// Referências (dup/fork) à instância; zero remove.
    refs: usize,
    /// Processo dono dos números de fd em `items`.
    owner_pid: u64,
}

#[derive(Debug)]
struct EpollWaiter {
    logical: u64,
    events_ptr: u64,
    maxevents: usize,
    deadline_ns: Option<u64>,
}

/// Endpoint de socket AF_UNIX (`socketpair`): o rx é um pipe interno em que
/// o outro lado escreve; o tx é um pipe interno em que nós escrevemos.
#[derive(Debug)]
struct SocketState {
    rx_pipe: u64,
    tx_pipe: u64,
    /// `rx_pipe`/`tx_pipe` são canais cuja ponta (leitor/escritor) é deste
    /// socket (ao fechar o último ref, decrementa a ponta). Para dgram
    /// vinculado, `tx_pipe` aponta para o rx do peer (não é dono).
    rx_owned: bool,
    tx_owned: bool,
    datagram: bool,
    refs: usize,
    read_closed: bool,
    write_closed: bool,
    /// Caminho AF_UNIX vinculado (pathname ou "\0" + abstrato).
    bound_path: Option<String>,
    listening: bool,
    backlog: usize,
    /// Endpoints de conexões aceitas aguardando `accept`.
    pending: VecDeque<u64>,
    /// Tids lógicos bloqueados em `accept`.
    accept_waiters: Vec<u64>,
    /// Socket criado com `socket(AF_INET, ...)`.
    inet: bool,
    /// Endereço `(ip, porta)` vinculado (AF_INET; ip em ordem de host).
    inet_bound: Option<(u32, u16)>,
    /// Peer AF_INET conectado (UDP: destino do connect; TCP: extremo aceito).
    inet_peer: Option<(u32, u16)>,
    /// Conectado ao `logd` virtual (`/dev/socket/logdw`): escritas viram
    /// registros em `android_log_raw`.
    logd: bool,
    /// Cliente do leitor virtual `/dev/socket/logdr` (comandos de logcat:
    /// escritas geram frames `log_msg` no rx_pipe).
    logdr_client: bool,
    /// Comando `stream` (vs `dumpAndClose`): fica recebendo novos logs.
    logdr_stream: bool,
    /// Filtros de id/pid do cliente stream.
    logdr_lids: Vec<u8>,
    logdr_pid: Option<u32>,
    /// Socket AF_NETLINK (NETLINK_ROUTE virtual: lo + 127.0.0.1/::1).
    netlink: bool,
    nl_proto: u32,
    nl_pid: u32,
    nl_groups: u32,
    /// Cliente do property service virtual (`/dev/socket/property_service`).
    property_client: bool,
}

/// Processo filho criado por `clone` fork-like: pai (pid lógico).
#[derive(Debug, Clone, Copy)]
struct ProcInfo {
    parent: u64,
}

/// Evento de status de um filho aguardando `wait4` (saída, parada ou
/// continuação por job control).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildExit {
    Exited(i32),
    Signaled(u64),
    Stopped(u64),
    Continued,
}

/// Thread bloqueada em `wait4`.
#[derive(Debug)]
struct WaitWaiter {
    logical: u64,
    parent: u64,
    target: i64,
    status_ptr: u64,
    rusage_ptr: u64,
    options: u64,
}

/// Thread bloqueada em `waitid`.
#[derive(Debug)]
struct WaitIdWaiter {
    logical: u64,
    parent: u64,
    target: i64,
    infop: u64,
    options: u64,
}

/// Pedido de job control para o driver aplicar no scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobRequest {
    /// Para todas as threads do processo `pid`.
    Stop(u64),
    /// Retoma as threads paradas do processo `pid`.
    Resume(u64),
}

/// `accept` bloqueado: o que fazer quando uma conexão chega.
#[derive(Debug)]
struct PendingAccept {
    addr_ptr: u64,
    addrlen_ptr: u64,
    flags: u64,
}

/// Espera registrada no futex: tid lógico, deadline monotônico (ns) e bitset.
#[derive(Debug, Clone, Copy)]
struct FutexWaiter {
    logical: u64,
    deadline_ns: Option<u64>,
    bitset: u32,
}

const F_SEAL_SEAL: u32 = 0x1;
const F_SEAL_SHRINK: u32 = 0x2;
const F_SEAL_GROW: u32 = 0x4;
const F_SEAL_WRITE: u32 = 0x8;
const F_SEAL_FUTURE_WRITE: u32 = 0x10;
const F_SEAL_ALL: u32 = 0x1F;
const F_ADD_SEALS: u64 = 1033;
const F_GET_SEALS: u64 = 1034;
const MEMFD_CLOEXEC: u64 = 1;
const MEMFD_ALLOW_SEALING: u64 = 2;

/// Estado de um memfd: páginas físicas compartilhadas (`SharedPage`) com
/// mapeamentos `MAP_SHARED` (visibilidade ao vivo entre mapeamentos/fork e
/// leitura/escrita por fd), posição compartilhada e selos.
#[derive(Debug)]
struct MemfdState {
    pages: BTreeMap<u64, SharedPage>,
    len: usize,
    pos: u64,
    seals: u32,
    allow_sealing: bool,
}

impl MemfdState {
    fn new(allow_sealing: bool) -> Self {
        Self {
            pages: BTreeMap::new(),
            len: 0,
            pos: 0,
            seals: 0,
            allow_sealing,
        }
    }

    /// Obtém/cria a página física do índice `page`.
    fn page(&mut self, page: u64) -> SharedPage {
        self.pages
            .entry(page)
            .or_insert_with(SharedPage::zeroed)
            .clone()
    }

    fn read_at(&self, offset: usize, out: &mut [u8]) {
        out.fill(0);
        let n = out.len().min(self.len.saturating_sub(offset));
        let mut done = 0usize;
        while done < n {
            let abs = offset + done;
            let page_idx = (abs / PAGE_SIZE as usize) as u64;
            let off = abs % PAGE_SIZE as usize;
            let take = (PAGE_SIZE as usize - off).min(n - done);
            if let Some(page) = self.pages.get(&page_idx) {
                page.read_bytes(off, &mut out[done..done + take]);
            }
            done += take;
        }
    }

    fn write_at(&mut self, offset: usize, data: &[u8]) {
        let end = offset.saturating_add(data.len());
        if end > self.len {
            self.len = end;
        }
        let mut done = 0usize;
        while done < data.len() {
            let abs = offset + done;
            let page_idx = (abs / PAGE_SIZE as usize) as u64;
            let off = abs % PAGE_SIZE as usize;
            let take = (PAGE_SIZE as usize - off).min(data.len() - done);
            let page = self.page(page_idx);
            page.write_bytes(off, &data[done..done + take]);
            done += take;
        }
    }

    fn zero_range(&mut self, start: usize, end: usize) {
        let end = end.min(self.len);
        if start >= end {
            return;
        }
        let mut done = start;
        while done < end {
            let page_idx = (done / PAGE_SIZE as usize) as u64;
            let off = done % PAGE_SIZE as usize;
            let take = (PAGE_SIZE as usize - off).min(end - done);
            if let Some(page) = self.pages.get(&page_idx) {
                page.fill_range(off, off + take, 0);
            }
            done += take;
        }
    }

    fn set_len(&mut self, new_len: usize) {
        if new_len < self.len {
            let first_drop = new_len.div_ceil(PAGE_SIZE as usize) as u64;
            self.pages.retain(|&idx, _| idx < first_drop);
            let tail_off = new_len % PAGE_SIZE as usize;
            if tail_off != 0 {
                if let Some(page) = self.pages.get(&((new_len / PAGE_SIZE as usize) as u64)) {
                    page.fill_range(tail_off, PAGE_SIZE as usize, 0);
                }
            }
        } else if new_len > self.len {
            let old_len = self.len;
            self.len = new_len;
            self.zero_range(old_len, new_len);
        }
        self.len = new_len;
    }

    /// Páginas físicas para `mmap(MAP_SHARED)` cobrindo `[offset, offset+len)`.
    fn mmap_pages(&mut self, offset: u64, len: u64) -> Vec<SharedPage> {
        let start_page = offset / PAGE_SIZE;
        let count = len.div_ceil(PAGE_SIZE);
        (0..count).map(|i| self.page(start_page + i)).collect()
    }
}

fn sealed_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "sealed")
}

#[derive(Debug)]
enum FileData {
    Host(File),
    /// `memfd_create`: arquivo em memória com conteúdo/posição/selos
    /// compartilhados por `Rc`. `mmap(MAP_SHARED)` sincroniza as páginas de
    /// volta no memfd em `msync`/`munmap`/`mremap`/saída do processo (e o
    /// `ProcMm` compartilha o `Rc` no fork); escritas do mapeamento não são
    /// visíveis ao vivo em outro mapeamento antes da sincronização.
    Memfd {
        state: Rc<RefCell<MemfdState>>,
    },
    /// `/dev/zero`: leituras devolvem zeros; escritas são descartadas.
    Zero,
    /// Descritor padrão (0/1/2) duplicado via dup/fcntl: escreve no
    /// stdout/stderr capturado do kernel.
    Console {
        fd: u8,
    },
    /// Arquivo sintético (ex.: `/proc/self/maps`): conteúdo em memória.
    Mem {
        data: Vec<u8>,
        pos: u64,
    },
    /// Diretório aberto (`opendir`/`getdents64`): entradas (nome, d_type)
    /// e cursor por índice.
    Dir {
        entries: Vec<(String, u8)>,
        pos: usize,
    },
    /// Ponta de pipe anônimo (`pipe2`): id do pipe no kernel + se é escrita.
    Pipe {
        pipe_id: u64,
        write: bool,
    },
    /// eventfd (`eventfd2`): id no kernel.
    Eventfd {
        id: u64,
    },
    /// `signalfd4`: id no kernel.
    Signalfd {
        id: u64,
    },
    /// `timerfd_create`: id no kernel.
    Timerfd {
        id: u64,
    },
    /// Instância de epoll (`epoll_create1`): id no kernel.
    Epoll {
        id: u64,
    },
    /// Endpoint de socket AF_UNIX (`socketpair`): id no kernel.
    Socket {
        id: u64,
    },
}

/// Tabela de fds de um processo (fd -> descrição aberta) + próximo fd.
#[derive(Debug)]
struct FdTable {
    files: BTreeMap<u64, OpenFile>,
    next_fd: u64,
    /// Diretório de trabalho atual (virtual) do processo.
    cwd: String,
    /// Máscara de criação de arquivos (`umask`).
    umask: u32,
    /// Limites de recurso alterados por `setrlimit`/`prlimit64`.
    rlimits: BTreeMap<u64, (u64, u64)>,
}

impl Default for FdTable {
    fn default() -> Self {
        Self {
            files: BTreeMap::new(),
            next_fd: 3,
            cwd: "/".to_string(),
            umask: 0o022,
            rlimits: BTreeMap::new(),
        }
    }
}

#[derive(Debug)]
struct OpenFile {
    data: FileData,
    /// Caminho host (usado por dirfd/resolve de arquivos reais).
    #[allow(dead_code)]
    path: PathBuf,
    /// Caminho guest (`/system/lib64/libc.so`) para `/proc/self/fd` e maps.
    guest_path: PathBuf,
    /// Flags de status (`O_NONBLOCK` etc.; modo de acesso nos 2 bits baixos).
    status_flags: u64,
    /// `FD_CLOEXEC`: fechado num `execve` bem-sucedido (por fd).
    cloexec: bool,
}

impl OpenFile {
    fn host(file: File, path: PathBuf) -> Self {
        Self {
            data: FileData::Host(file),
            guest_path: path.clone(),
            path,
            status_flags: 0,
            cloexec: false,
        }
    }

    fn mem(data: Vec<u8>, path: PathBuf) -> Self {
        Self {
            data: FileData::Mem { data, pos: 0 },
            guest_path: path.clone(),
            path,
            status_flags: 0,
            cloexec: false,
        }
    }

    fn dir(entries: Vec<(String, u8)>, path: PathBuf) -> Self {
        Self {
            data: FileData::Dir { entries, pos: 0 },
            guest_path: path.clone(),
            path,
            status_flags: 0,
            cloexec: false,
        }
    }

    fn zero() -> Self {
        Self {
            data: FileData::Zero,
            guest_path: PathBuf::from("/dev/zero"),
            path: PathBuf::from("/dev/zero"),
            status_flags: 2,
            cloexec: false,
        }
    }

    fn memfd(state: Rc<RefCell<MemfdState>>, name: &str) -> Self {
        let path = PathBuf::from(format!("/memfd:{name} (deleted)"));
        Self {
            data: FileData::Memfd { state },
            guest_path: path.clone(),
            path,
            status_flags: 2,
            cloexec: false,
        }
    }

    fn console(fd: u64) -> Self {
        let path = PathBuf::from(if fd == 0 { "/dev/stdin" } else { "/dev/stdout" });
        Self {
            data: FileData::Console { fd: fd as u8 },
            guest_path: path.clone(),
            path,
            status_flags: 2,
            cloexec: false,
        }
    }

    fn pipe(pipe_id: u64, write: bool, status_flags: u64) -> Self {
        let path = PathBuf::from(if write { "pipe:[w]" } else { "pipe:[r]" });
        Self {
            data: FileData::Pipe { pipe_id, write },
            guest_path: path.clone(),
            path,
            status_flags,
            cloexec: false,
        }
    }

    fn eventfd(id: u64, status_flags: u64) -> Self {
        let path = PathBuf::from("anon_inode:[eventfd]");
        Self {
            data: FileData::Eventfd { id },
            guest_path: path.clone(),
            path,
            status_flags,
            cloexec: false,
        }
    }

    fn signalfd(id: u64, status_flags: u64) -> Self {
        let path = PathBuf::from("anon_inode:[signalfd]");
        Self {
            data: FileData::Signalfd { id },
            guest_path: path.clone(),
            path,
            status_flags,
            cloexec: false,
        }
    }

    fn timerfd(id: u64, status_flags: u64) -> Self {
        let path = PathBuf::from("anon_inode:[timerfd]");
        Self {
            data: FileData::Timerfd { id },
            guest_path: path.clone(),
            path,
            status_flags,
            cloexec: false,
        }
    }

    fn epoll(id: u64) -> Self {
        let path = PathBuf::from("anon_inode:[eventpoll]");
        Self {
            data: FileData::Epoll { id },
            guest_path: path.clone(),
            path,
            status_flags: 2,
            cloexec: false,
        }
    }

    fn socket(id: u64, status_flags: u64) -> Self {
        let path = PathBuf::from("socket:[unix]");
        Self {
            data: FileData::Socket { id },
            guest_path: path.clone(),
            path,
            status_flags,
            cloexec: false,
        }
    }

    /// Lê até `out.len()` bytes (de `offset` se dado; senão da posição atual).
    fn read_into(&mut self, offset: Option<u64>, out: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.data {
            FileData::Host(f) => {
                if let Some(off) = offset {
                    f.seek(SeekFrom::Start(off))?;
                }
                f.read(out)
            }
            FileData::Mem { data, pos } => {
                let start = offset.unwrap_or(*pos) as usize;
                if start >= data.len() {
                    if offset.is_none() {
                        *pos = data.len() as u64;
                    }
                    return Ok(0);
                }
                let n = out.len().min(data.len() - start);
                out[..n].copy_from_slice(&data[start..start + n]);
                if offset.is_none() {
                    *pos = (start + n) as u64;
                }
                Ok(n)
            }
            FileData::Dir { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "is a directory",
            )),
            FileData::Zero => {
                out.fill(0);
                Ok(out.len())
            }
            FileData::Memfd { state } => {
                let mut st = state.borrow_mut();
                let start = offset.unwrap_or(st.pos) as usize;
                if start >= st.len {
                    if offset.is_none() {
                        st.pos = st.len as u64;
                    }
                    return Ok(0);
                }
                let n = out.len().min(st.len - start);
                st.read_at(start, &mut out[..n]);
                if offset.is_none() {
                    st.pos = (start + n) as u64;
                }
                Ok(n)
            }
            FileData::Console { .. } => Ok(0),
            FileData::Pipe { .. }
            | FileData::Eventfd { .. }
            | FileData::Signalfd { .. }
            | FileData::Timerfd { .. }
            | FileData::Epoll { .. }
            | FileData::Socket { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "pipe",
            )),
        }
    }

    fn write_data(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let append = self.status_flags & 0o2000 != 0; // O_APPEND
        match &mut self.data {
            FileData::Host(f) => {
                if append {
                    f.seek(SeekFrom::End(0))?;
                }
                Write::write(f, buf)
            }
            FileData::Mem { data, pos } => {
                let start = *pos as usize;
                if start + buf.len() > data.len() {
                    data.resize(start + buf.len(), 0);
                }
                data[start..start + buf.len()].copy_from_slice(buf);
                *pos = (start + buf.len()) as u64;
                Ok(buf.len())
            }
            FileData::Dir { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "is a directory",
            )),
            FileData::Zero => Ok(buf.len()),
            FileData::Memfd { state } => {
                let mut st = state.borrow_mut();
                if st.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
                    return Err(sealed_error());
                }
                if append {
                    st.pos = st.len as u64;
                }
                let start = st.pos as usize;
                if start.saturating_add(buf.len()) > st.len && st.seals & F_SEAL_GROW != 0 {
                    return Err(sealed_error());
                }
                st.write_at(start, buf);
                st.pos = (start + buf.len()) as u64;
                Ok(buf.len())
            }
            FileData::Console { .. } => Ok(buf.len()),
            FileData::Pipe { .. }
            | FileData::Eventfd { .. }
            | FileData::Signalfd { .. }
            | FileData::Timerfd { .. }
            | FileData::Epoll { .. }
            | FileData::Socket { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "pipe",
            )),
        }
    }

    fn truncate(&mut self, len: u64) -> std::io::Result<()> {
        match &mut self.data {
            FileData::Host(f) => f.set_len(len),
            FileData::Mem { data, .. } => {
                data.resize(len as usize, 0);
                Ok(())
            }
            FileData::Memfd { state } => {
                let mut st = state.borrow_mut();
                let new_len = len as usize;
                if new_len < st.len && st.seals & F_SEAL_SHRINK != 0 {
                    return Err(sealed_error());
                }
                if new_len > st.len && st.seals & F_SEAL_GROW != 0 {
                    return Err(sealed_error());
                }
                st.set_len(new_len);
                Ok(())
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ESPIPE",
            )),
        }
    }

    /// Leitura para `sendfile` com offset explícito (não altera a posição do
    /// arquivo host) ou posição corrente; só fontes regulares/memória.
    fn read_for_sendfile(
        &mut self,
        explicit: Option<u64>,
        buf: &mut [u8],
    ) -> std::io::Result<usize> {
        match &mut self.data {
            FileData::Host(f) => {
                if let Some(off) = explicit {
                    let cur = f.stream_position()?;
                    f.seek(SeekFrom::Start(off))?;
                    let r = Read::read(f, buf);
                    let _ = f.seek(SeekFrom::Start(cur));
                    r
                } else {
                    Read::read(f, buf)
                }
            }
            FileData::Mem { data, pos } => {
                let start = explicit.unwrap_or(*pos) as usize;
                if start >= data.len() {
                    if explicit.is_none() {
                        *pos = data.len() as u64;
                    }
                    return Ok(0);
                }
                let n = buf.len().min(data.len() - start);
                buf[..n].copy_from_slice(&data[start..start + n]);
                if explicit.is_none() {
                    *pos = (start + n) as u64;
                }
                Ok(n)
            }
            FileData::Memfd { state } => {
                let mut st = state.borrow_mut();
                let start = explicit.unwrap_or(st.pos) as usize;
                if start >= st.len {
                    if explicit.is_none() {
                        st.pos = st.len as u64;
                    }
                    return Ok(0);
                }
                let n = buf.len().min(st.len - start);
                st.read_at(start, &mut buf[..n]);
                if explicit.is_none() {
                    st.pos = (start + n) as u64;
                }
                Ok(n)
            }
            FileData::Zero => {
                buf.fill(0);
                Ok(buf.len())
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a sendfile source",
            )),
        }
    }

    /// `fallocate(fd, mode, offset, len)`: aloca/estende (modo 0), honra
    /// `KEEP_SIZE`, zera (`ZERO_RANGE`) e fura (`PUNCH_HOLE|KEEP_SIZE`).
    fn allocate(&mut self, offset: u64, len: u64, mode: u64) -> std::io::Result<()> {
        let keep_size = mode & 1 != 0;
        let punch = mode & 2 != 0;
        let zero = mode & 4 != 0;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "overflow"))?;
        match &mut self.data {
            FileData::Host(f) => {
                if punch || zero {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "punch/zero",
                    ));
                }
                let cur = f.metadata()?.len();
                if !keep_size && end > cur {
                    f.set_len(end)?;
                }
                Ok(())
            }
            FileData::Mem { data, .. } => {
                let end_u = usize::try_from(end).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "overflow")
                })?;
                if punch {
                    let a = (offset as usize).min(data.len());
                    let b = end_u.min(data.len());
                    if a < b {
                        data[a..b].fill(0);
                    }
                } else if zero {
                    if !keep_size && end_u > data.len() {
                        data.resize(end_u, 0);
                    }
                    let a = (offset as usize).min(data.len());
                    let b = end_u.min(data.len());
                    if a < b {
                        data[a..b].fill(0);
                    }
                } else if !keep_size && end_u > data.len() {
                    data.resize(end_u, 0);
                }
                Ok(())
            }
            FileData::Memfd { state } => {
                let mut st = state.borrow_mut();
                if st.seals & F_SEAL_WRITE != 0 {
                    return Err(sealed_error());
                }
                let end_u = usize::try_from(end).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "overflow")
                })?;
                if punch {
                    let a = (offset as usize).min(st.len);
                    let b = end_u.min(st.len);
                    st.zero_range(a, b);
                } else if zero {
                    if !keep_size && end_u > st.len {
                        if st.seals & F_SEAL_GROW != 0 {
                            return Err(sealed_error());
                        }
                        st.set_len(end_u);
                    }
                    let a = (offset as usize).min(st.len);
                    let b = end_u.min(st.len);
                    st.zero_range(a, b);
                } else if !keep_size && end_u > st.len {
                    if st.seals & F_SEAL_GROW != 0 {
                        return Err(sealed_error());
                    }
                    st.set_len(end_u);
                }
                Ok(())
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "not regular",
            )),
        }
    }

    fn sync(&mut self) -> std::io::Result<()> {
        match &mut self.data {
            FileData::Host(f) => f.sync_all(),
            FileData::Memfd { .. } => Ok(()),
            FileData::Pipe { .. }
            | FileData::Eventfd { .. }
            | FileData::Signalfd { .. }
            | FileData::Timerfd { .. }
            | FileData::Epoll { .. }
            | FileData::Socket { .. }
            | FileData::Dir { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "EINVAL",
            )),
            _ => Ok(()),
        }
    }

    fn position(&mut self) -> std::io::Result<u64> {
        match &mut self.data {
            FileData::Host(f) => f.stream_position(),
            FileData::Mem { pos, .. } => Ok(*pos),
            FileData::Memfd { state } => Ok(state.borrow().pos),
            FileData::Console { .. } => Ok(0),
            FileData::Dir { pos, .. } => Ok(*pos as u64),
            FileData::Zero
            | FileData::Pipe { .. }
            | FileData::Eventfd { .. }
            | FileData::Signalfd { .. }
            | FileData::Timerfd { .. }
            | FileData::Epoll { .. }
            | FileData::Socket { .. } => Ok(0),
        }
    }

    fn length(&mut self) -> std::io::Result<u64> {
        match &mut self.data {
            FileData::Host(f) => f.seek(SeekFrom::End(0)),
            FileData::Mem { data, .. } => Ok(data.len() as u64),
            FileData::Memfd { state } => Ok(state.borrow().len as u64),
            FileData::Dir { entries, .. } => Ok(entries.len() as u64),
            FileData::Zero
            | FileData::Console { .. }
            | FileData::Pipe { .. }
            | FileData::Eventfd { .. }
            | FileData::Signalfd { .. }
            | FileData::Timerfd { .. }
            | FileData::Epoll { .. }
            | FileData::Socket { .. } => Ok(0),
        }
    }

    fn seek_to(&mut self, pos: u64) -> std::io::Result<u64> {
        match &mut self.data {
            FileData::Host(f) => f.seek(SeekFrom::Start(pos)),
            FileData::Mem { pos: p, .. } => {
                *p = pos;
                Ok(pos)
            }
            FileData::Memfd { state } => {
                state.borrow_mut().pos = pos;
                Ok(pos)
            }
            FileData::Dir { pos: p, entries } => {
                *p = (pos as usize).min(entries.len());
                Ok(pos)
            }
            FileData::Zero | FileData::Console { .. } => Ok(0),
            FileData::Pipe { .. }
            | FileData::Eventfd { .. }
            | FileData::Signalfd { .. }
            | FileData::Timerfd { .. }
            | FileData::Epoll { .. }
            | FileData::Socket { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ESPIPE",
            )),
        }
    }

    fn try_clone(&self) -> std::io::Result<OpenFile> {
        let data = match &self.data {
            FileData::Host(f) => FileData::Host(f.try_clone()?),
            FileData::Memfd { state } => FileData::Memfd {
                state: Rc::clone(state),
            },
            FileData::Mem { data, pos } => FileData::Mem {
                data: data.clone(),
                pos: *pos,
            },
            FileData::Dir { entries, pos } => FileData::Dir {
                entries: entries.clone(),
                pos: *pos,
            },
            FileData::Pipe { pipe_id, write } => FileData::Pipe {
                pipe_id: *pipe_id,
                write: *write,
            },
            FileData::Eventfd { id } => FileData::Eventfd { id: *id },
            FileData::Signalfd { id } => FileData::Signalfd { id: *id },
            FileData::Timerfd { id } => FileData::Timerfd { id: *id },
            FileData::Epoll { id } => FileData::Epoll { id: *id },
            FileData::Socket { id } => FileData::Socket { id: *id },
            FileData::Zero => FileData::Zero,
            FileData::Console { fd } => FileData::Console { fd: *fd },
        };
        Ok(OpenFile {
            data,
            path: self.path.clone(),
            guest_path: self.guest_path.clone(),
            status_flags: self.status_flags,
            cloexec: self.cloexec,
        })
    }

    fn fstat_bytes(&self, out: &mut [u8; STAT_SIZE]) -> bool {
        match &self.data {
            FileData::Host(f) => match f.metadata() {
                Ok(meta) => {
                    fill_stat(&meta, out);
                    true
                }
                Err(_) => false,
            },
            FileData::Mem { data, .. } => {
                fill_stat_raw(data.len() as u64, false, out);
                true
            }
            FileData::Memfd { state } => {
                fill_stat_raw(state.borrow().len as u64, false, out);
                true
            }
            FileData::Dir { .. } => {
                fill_stat_raw(4096, true, out);
                true
            }
            FileData::Pipe { .. } => {
                fill_stat_raw(0, false, out);
                // S_IFIFO | 0600
                out[16..20].copy_from_slice(&0o010600u32.to_le_bytes());
                true
            }
            FileData::Eventfd { .. }
            | FileData::Signalfd { .. }
            | FileData::Timerfd { .. }
            | FileData::Epoll { .. } => {
                fill_stat_raw(0, false, out);
                // S_IFREG | 0600 (anon_inode)
                out[16..20].copy_from_slice(&0o100600u32.to_le_bytes());
                true
            }
            FileData::Socket { .. } => {
                fill_stat_raw(0, false, out);
                // S_IFSOCK | 0600
                out[16..20].copy_from_slice(&0o140600u32.to_le_bytes());
                true
            }
            FileData::Zero | FileData::Console { .. } => {
                fill_stat_raw(0, false, out);
                // S_IFCHR | 0666
                out[16..20].copy_from_slice(&0o020666u32.to_le_bytes());
                true
            }
        }
    }
}

/// Pedido de thread criado por `clone(CLONE_THREAD...)`: o driver do
/// runtime (que tem o `Scheduler`) deve chamar `Runtime::spawn_thread` com o
/// contexto do filho e depois `bind_clone(logical_tid, real_id)`.
#[derive(Debug, Clone)]
pub struct CloneRequest {
    /// Tid lógico devolvido ao pai por `clone` e reportado por `gettid`.
    pub logical_tid: u64,
    /// Contexto inicial do filho: cópia do pai com `x0 = 0`, `sp = stack`
    /// e `tpidr_el0 = tls` (CLONE_SETTLS).
    pub context: GuestCpuContext,
}

/// Estado de memória virtual de um processo: arenas de alocação (`brk`,
/// `mmap`/`mremap`) e reservas `PROT_NONE` ainda sem páginas materiais.
/// Cada processo forkado tem o seu (o filho herda uma cópia no fork).
/// Região de um mapeamento de arquivo de propriedades (`/dev/__properties__/
/// <contexto>`): patched ao vivo quando o property service atualiza o store.
#[derive(Debug, Clone, Copy)]
struct PropMap {
    addr: u64,
    len: u64,
}

/// Nome de arquivo de um mapeamento (`/proc/self/maps` coerente): cobre
/// `[addr, addr+len)` a partir de `offset` do arquivo `path`.
#[derive(Debug, Clone)]
struct MapName {
    addr: u64,
    len: u64,
    offset: u64,
    path: String,
}

#[derive(Debug, Clone)]
struct ProcMm {
    brk: u64,
    mmap_next: u64,
    reservations: Vec<(u64, u64)>,
    reserve_next: u64,
    huge_next: u64,
    prop_maps: Vec<PropMap>,
    map_names: Vec<MapName>,
}

impl Default for ProcMm {
    fn default() -> Self {
        Self {
            brk: 0,
            mmap_next: MMAP_START,
            reservations: Vec::new(),
            reserve_next: RESERVE_START,
            huge_next: HUGE_START,
            prop_maps: Vec::new(),
            map_names: Vec::new(),
        }
    }
}

/// Mensagem de log Android capturada do `logd` virtual (`/dev/socket/logdw`).
/// Layout do datagrama (API 30, little-endian): `id u8`, `pid u16`,
/// `sec u32`, `nsec u32`, `priority u8`, `tag NUL`, `mensagem NUL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidLog {
    pub id: u8,
    pub priority: u8,
    pub pid: u16,
    pub sec: u32,
    pub nsec: u32,
    pub tag: String,
    pub message: String,
}

fn parse_android_log(data: &[u8]) -> Option<AndroidLog> {
    if data.len() < 12 {
        return None;
    }
    let id = data[0];
    let pid = u16::from_le_bytes([data[1], data[2]]);
    let sec = u32::from_le_bytes(data[3..7].try_into().unwrap());
    let nsec = u32::from_le_bytes(data[7..11].try_into().unwrap());
    let priority = data[11];
    let rest = &data[12..];
    let tag_end = rest.iter().position(|&c| c == 0)?;
    let tag = String::from_utf8_lossy(&rest[..tag_end]).into_owned();
    let msg_bytes = &rest[tag_end + 1..];
    let msg_end = msg_bytes
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(msg_bytes.len());
    let message = String::from_utf8_lossy(&msg_bytes[..msg_end]).into_owned();
    Some(AndroidLog {
        id,
        priority,
        pid,
        sec,
        nsec,
        tag,
        message,
    })
}

#[derive(Debug)]
pub struct MinimalKernel {
    pub pid: i32,
    /// Saída capturada de `write(1, ...)`.
    pub stdout: Vec<u8>,
    /// Saída capturada de `write(2, ...)`.
    pub stderr: Vec<u8>,
    /// Números de syscall não implementados, na ordem em que chegaram.
    pub unsupported: Vec<u64>,
    /// Mensagens capturadas via HLE `svc #1` (id [`HLE_HOST_LOG`]).
    pub hle_logs: Vec<Vec<u8>>,
    /// Ids de host call (`svc #1`) não implementados.
    pub unsupported_host_calls: Vec<u32>,
    /// Log opcional de syscalls (número + args) p/ depuração de bring-up.
    pub call_log: Vec<(u64, [u64; 6])>,
    /// Quando `true`, registra cada syscall em `call_log`.
    pub trace_calls: bool,
    rng_state: u64,
    sysroot: Option<PathBuf>,
    /// Overlays de caminhos guest (prefixo absoluto normalizado -> host path),
    /// consultados antes do sysroot em ordem de prefixo mais longo.
    overlays: Vec<(String, PathBuf)>,
    /// Tabela de fds do processo ativo (`active_pid`).
    files: BTreeMap<u64, OpenFile>,
    next_fd: u64,
    /// Processo cuja tabela está em `files`/`next_fd`.
    active_pid: u64,
    /// Tabelas de fds de processos inativos.
    proc_fd_tables: BTreeMap<u64, FdTable>,
    /// `/proc/<pid>/cmdline` (argv separado por NUL) por processo.
    proc_cmdline: BTreeMap<u64, Vec<u8>>,
    /// `/proc/<pid>/exe` (caminho do executável) por processo; processos
    /// não-exec'd (driver) usam `/system/bin/linker64` como fallback.
    proc_exe: BTreeMap<u64, String>,
    /// `/proc/<pid>/environ` (envp separado por NUL).
    proc_environ: BTreeMap<u64, Vec<u8>>,
    /// Propriedades Android do property service virtual (nome, valor).
    properties: Vec<(String, String)>,
    /// Estado de mm (arenas/reservas) por pid de processo.
    proc_mm: BTreeMap<u64, ProcMm>,
    /// Próximo tid lógico para `clone` (evita colidir com GuestThreadId crus).
    next_tid: u64,
    pending_clones: Vec<CloneRequest>,
    logical_to_real: BTreeMap<u64, GuestThreadId>,
    real_to_logical: BTreeMap<GuestThreadId, u64>,
    /// `FUTEX_WAIT`: endereço (sem tag) -> waiters (FIFO).
    futex_waiters: BTreeMap<u64, Vec<FutexWaiter>>,
    /// Tids lógicos a acordar (o driver chama `Scheduler::wake`).
    wake_requests: Vec<GuestThreadId>,
    /// Valor que o `wake` deve deixar em x0 da thread lógica acordada:
    /// `0` para futex acordado por `FUTEX_WAKE`/`CLEARTID`, `-ETIMEDOUT` no
    /// timeout. O driver aplica antes de acordar (ex.: `Runtime::set_thread_x0`).
    pending_x0: BTreeMap<u64, i64>,
    /// `CLONE_CHILD_CLEARTID`: tid lógico -> endereço a zerar/acordar no exit.
    clear_child_tid: BTreeMap<u64, u64>,
    /// Ações de sinal registradas por `rt_sigaction`, por processo
    /// (pid -> sig -> ação). Fork herda uma cópia; exec reseta handlers
    /// capturados e preserva SIG_IGN.
    sigactions: BTreeMap<u64, BTreeMap<u64, SigAction>>,
    /// Máscara de sinais bloqueados por tid lógico (bit sig-1).
    sig_masks: BTreeMap<u64, u64>,
    /// Sinais pendentes por tid lógico (bloqueados no momento da entrega).
    sig_pending: BTreeMap<u64, u64>,
    /// Pilha alternativa de sinal por tid lógico: (ss_sp, ss_size, flags).
    sig_altstacks: BTreeMap<u64, (u64, u64, u32)>,
    /// Threads bloqueadas em `rt_sigtimedwait`.
    sigwait_waiters: Vec<SigWaitWaiter>,
    /// Waiters de `FUTEX_LOCK_PI` por endereço (FIFO).
    pi_waiters: BTreeMap<u64, Vec<PiWaiter>>,
    /// Cabeça de robust list por tid lógico (`set_robust_list`).
    robust_heads: BTreeMap<u64, u64>,
    /// pid por tid lógico (só líderes forkados; demais usam `self.pid`).
    thread_pid: BTreeMap<u64, u64>,
    /// Processos filhos vivos (pid -> pai).
    processes: BTreeMap<u64, ProcInfo>,
    /// Process group id por pid; ausente = pid (grupo próprio).
    proc_pgid: BTreeMap<u64, u64>,
    /// Session id por pid; ausente = pid (sessão própria).
    proc_sid: BTreeMap<u64, u64>,
    /// Eventos de filhos (saída/parada/continuação) ainda não coletados por
    /// `wait4`, por pid em ordem.
    child_events: BTreeMap<u64, VecDeque<ChildExit>>,
    /// Threads bloqueadas em `wait4`.
    wait_waiters: Vec<WaitWaiter>,
    /// Threads bloqueadas em `waitid`.
    wait_id_waiters: Vec<WaitIdWaiter>,
    /// Processos parados por job control: pid -> sinal que parou.
    proc_stops: BTreeMap<u64, u64>,
    /// Pedidos de parada/retomada de processo para o driver (scheduler).
    job_requests: Vec<JobRequest>,
    /// Snapshots de memoria de filhos forkados (pid -> GuestMemory copia).
    fork_snapshots: BTreeMap<u64, GuestMemory>,
    /// Escritas adiadas por tid logico (destino em outro processo).
    pending_writes: BTreeMap<u64, Vec<(u64, Vec<u8>)>>,
    /// Escritas adiadas do kernel que ignoram a proteção de escrita do guest
    /// (ex.: atualização ao vivo da área de propriedades mapeada só-leitura).
    pending_force_writes: BTreeMap<u64, Vec<(u64, Vec<u8>)>>,
    /// Datagramas crus enviados ao `logd` virtual (`/dev/socket/logdw`).
    pub android_log_raw: Vec<Vec<u8>>,
    /// Mensagens de log Android parseadas do `logd` virtual.
    pub android_logs: Vec<AndroidLog>,
    /// Primeiro sinal fatal entregue (tid lógico, sinal) — diagnóstico.
    terminated_by_signal: Option<(u64, u64)>,
    /// Máscara anterior de threads em `rt_sigsuspend` (restaurada ao entregar).
    sig_suspend_old: BTreeMap<u64, u64>,
    /// Origem de sinais pendentes: (tid lógico, sinal) -> (si_code, si_errno, si_pid).
    sig_pending_info: BTreeMap<(u64, u64), (i32, i32, u32)>,
    /// `siginfo_t` enfileirado por `rt_sigqueueinfo`/`rt_tgsigqueueinfo`:
    /// (tid lógico, sinal) -> 128 bytes.
    sig_queued: BTreeMap<(u64, u64), Vec<u8>>,
    /// Pipes anônimos (`pipe2`): id -> estado.
    pipes: BTreeMap<u64, PipeState>,
    next_pipe_id: u64,
    /// Operações bloqueadas em pipes, por tid lógico.
    pending_pipe_ops: BTreeMap<u64, PendingPipeOp>,
    /// `splice` bloqueados por tid lógico (fonte vazia / destino cheio).
    pending_splices: BTreeMap<u64, PendingSplice>,
    /// `tee` bloqueados (origem vazia / destino cheio).
    pending_tees: BTreeMap<u64, PendingTee>,
    /// `vmsplice` bloqueados (pipe cheio na escrita / vazio na leitura).
    pending_vmsplices: BTreeMap<u64, PendingVmSplice>,
    /// eventfds (`eventfd2`): id -> estado.
    eventfds: BTreeMap<u64, EventfdState>,
    next_eventfd_id: u64,
    /// Operações bloqueadas em eventfd, por tid lógico.
    pending_eventfd_ops: BTreeMap<u64, PendingEventfdOp>,
    /// signalfds (`signalfd4`): id -> estado.
    signalfds: BTreeMap<u64, SignalfdState>,
    next_signalfd_id: u64,
    /// timerfds (`timerfd_create`): id -> estado.
    timerfds: BTreeMap<u64, TimerfdState>,
    next_timerfd_id: u64,
    /// Threads bloqueadas em `ppoll`.
    poll_waiters: Vec<PollWaiter>,
    /// Instâncias de epoll: id -> estado.
    epolls: BTreeMap<u64, EpollState>,
    next_epoll_id: u64,
    /// Endpoints de socket AF_UNIX: id -> estado.
    sockets: BTreeMap<u64, SocketState>,
    next_socket_id: u64,
    /// Bindings AF_UNIX: caminho (pathname ou "\0"+abstrato) -> id do socket.
    unix_bindings: BTreeMap<String, u64>,
    /// Bindings AF_INET: (ip, porta) -> id do socket.
    inet_bindings: BTreeMap<(u32, u16), u64>,
    /// Remetentes UDP por canal rx (para preencher o endereço no recvfrom).
    udp_senders: BTreeMap<u64, VecDeque<(u32, u16)>>,
    next_ephemeral_port: u16,
    /// `accept` bloqueados, por tid lógico.
    pending_accept_ops: BTreeMap<u64, PendingAccept>,
    /// Nome de thread (`prctl(PR_SET_NAME)`), por tid lógico; padrão "probe".
    thread_names: BTreeMap<u64, String>,
    /// Controle pendente por canal (fds já clonados/ref-contados no envio
    /// via `SCM_RIGHTS`, independentes do fechamento/remoção pelo remetente).
    ancillary: BTreeMap<u64, VecDeque<Vec<OpenFile>>>,
    /// Máscara de criação de arquivos (`umask`).
    umask: u32,
    /// Diretório de trabalho atual (virtual).
    cwd: String,
    /// Limites de recurso alterados via setrlimit/prlimit64 (demais: padrão).
    rlimits: BTreeMap<u64, (u64, u64)>,
    /// Início do relógio monotônico do kernel (tempo real do host).
    start: std::time::Instant,
    /// Avanço virtual do relógio (nanosleep/clock_nanosleep não dormem de
    /// verdade: adiantam o offset).
    virtual_offset_ns: u64,
}

impl Default for MinimalKernel {
    fn default() -> Self {
        Self::new()
    }
}

fn err(e: u64) -> SyscallDisposition {
    SyscallDisposition::Complete {
        return_value: e.wrapping_neg(),
    }
}

fn ok(value: u64) -> SyscallDisposition {
    SyscallDisposition::Complete {
        return_value: value,
    }
}

fn read_c_string(memory: &GuestMemory, addr: u64, max: usize) -> Option<String> {
    let addr = untag(addr);
    let mut out = Vec::new();
    for i in 0..max as u64 {
        let mut b = [0u8; 1];
        read_guest(memory, addr.checked_add(i)?, &mut b).ok()?;
        if b[0] == 0 {
            break;
        }
        out.push(b[0]);
    }
    String::from_utf8(out).ok()
}

/// Remove a tag TBI/MTE (bits 63:56) de ponteiro de usuário, como o
/// `untagged_addr()` do kernel Linux (scudo/MTE usam o top byte na heap).
#[inline]
fn untag(addr: u64) -> u64 {
    addr & 0x00FF_FFFF_FFFF_FFFF
}

fn read_guest(
    memory: &GuestMemory,
    addr: u64,
    out: &mut [u8],
) -> Result<(), hyperbridge_memory::MemoryError> {
    memory.read_bytes(untag(addr), out)
}

fn write_guest(
    memory: &mut GuestMemory,
    addr: u64,
    data: &[u8],
) -> Result<(), hyperbridge_memory::MemoryError> {
    memory.write_bytes(untag(addr), data)
}

fn read_guest_u64(memory: &GuestMemory, addr: u64) -> Result<u64, hyperbridge_memory::MemoryError> {
    memory.read_u64(untag(addr))
}

/// Gera o texto de `/proc/self/maps` a partir das páginas materiais do
/// `GuestMemory` (agrupa páginas contíguas com a mesma proteção).
fn build_proc_maps(memory: &GuestMemory, map_names: &[MapName]) -> String {
    let mut out = String::new();
    let label_for = |addr: u64| -> Option<(String, u64)> {
        map_names
            .iter()
            .find(|m| addr >= m.addr && addr < m.addr.saturating_add(m.len))
            .map(|m| (m.path.clone(), m.offset + (addr - m.addr)))
    };
    type MapsRun = (u64, u64, PageProtection, Option<(String, u64)>);
    let mut cur: Option<MapsRun> = None;
    for (addr, _ptr, prot) in memory.iter_pages() {
        let label = label_for(addr);
        match cur.take() {
            Some((start, end, p, l))
                if p == prot
                    && end == addr
                    && l.as_ref().map(|x| x.0.as_str()) == label.as_ref().map(|x| x.0.as_str())
                    && match (&l, &label) {
                        (Some(a), Some(b)) => b.1 == a.1 + PAGE_SIZE,
                        (None, None) => true,
                        _ => false,
                    } =>
            {
                cur = Some((start, addr + PAGE_SIZE, p, l));
            }
            Some((start, end, p, l)) => {
                push_maps_line(&mut out, start, end, p, l.as_ref());
                cur = Some((addr, addr + PAGE_SIZE, prot, label));
            }
            None => cur = Some((addr, addr + PAGE_SIZE, prot, label)),
        }
    }
    if let Some((start, end, p, l)) = cur {
        push_maps_line(&mut out, start, end, p, l.as_ref());
    }
    out
}

fn push_maps_line(
    out: &mut String,
    start: u64,
    end: u64,
    p: PageProtection,
    label: Option<&(String, u64)>,
) {
    let r = if p.read { 'r' } else { '-' };
    let w = if p.write { 'w' } else { '-' };
    let x = if p.exec { 'x' } else { '-' };
    let (offset, path) = match label {
        Some((path, off)) => (*off, path.as_str()),
        None => (0, ""),
    };
    out.push_str(&format!(
        "{start:08x}-{end:08x} {r}{w}{x}p {offset:08x} 00:00 0 {path}\n"
    ));
}

fn fill_stat(meta: &std::fs::Metadata, out: &mut [u8; STAT_SIZE]) {
    fill_stat_raw(meta.len(), meta.is_dir(), out);
}

fn fill_stat_raw(size: u64, is_dir: bool, out: &mut [u8; STAT_SIZE]) {
    out.fill(0);
    let mode: u32 = if is_dir { 0o040755 } else { 0o100755 };
    let size = size as i64;
    let blocks = (size + 511) / 512;
    const MTIME: i64 = 1_700_000_000;
    out[8..16].copy_from_slice(&1u64.to_le_bytes()); // st_ino
    out[16..20].copy_from_slice(&mode.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // st_nlink
    out[48..56].copy_from_slice(&size.to_le_bytes());
    out[56..60].copy_from_slice(&(PAGE_SIZE as i32).to_le_bytes()); // st_blksize
    out[64..72].copy_from_slice(&blocks.to_le_bytes());
    out[72..80].copy_from_slice(&MTIME.to_le_bytes()); // st_atime
    out[88..96].copy_from_slice(&MTIME.to_le_bytes()); // st_mtime
    out[104..112].copy_from_slice(&MTIME.to_le_bytes()); // st_ctime
}

// --- Área de propriedades sintética (/dev/__properties__) ---
// Formato `prop_area` e `PropertyInfoArea` do bionic API 30 (magic/versão e
// trie serializada), gerados em memória sem copiar binários da imagem AOSP.
const PROP_AREA_MAGIC: u32 = 0x504f_5250; // "PROP"
const PROP_AREA_VERSION: u32 = 0xfc6e_d0ab;
const SYNTH_PROP_CONTEXT: &str = "u:object_r:system_prop:s0";
/// Tamanho fixo do arquivo da área de contexto: permite atualizar o conteúdo
/// ao vivo sem remapear (o header guarda o `bytes_used` real).
const PROP_AREA_FILE_SIZE: usize = 64 * 1024;
const SYNTH_PROP_CONTEXT_PATH: &str = "/dev/__properties__/u:object_r:system_prop:s0";

fn is_property_context_path(path: &std::path::Path) -> bool {
    path.to_str() == Some(SYNTH_PROP_CONTEXT_PATH)
}

/// Propriedades sintéticas expostas via `__system_property_get`/`find`.
const SYNTH_PROPERTIES: &[(&str, &str)] = &[
    ("ro.build.version.sdk", "30"),
    ("ro.build.version.release", "11"),
    ("ro.build.version.codename", "REL"),
    ("ro.build.id", "RP1A.200720.009"),
    ("ro.build.type", "userdebug"),
    ("ro.build.tags", "test-keys"),
    (
        "ro.build.fingerprint",
        "Android/hyperbridge/generic_arm64:11/RP1A/200720.009/1:userdebug/test-keys",
    ),
    ("ro.product.brand", "Android"),
    ("ro.product.manufacturer", "HyperBridge"),
    ("ro.product.model", "HyperBridge"),
    ("ro.product.device", "generic_arm64"),
    ("ro.product.name", "aosp_arm64"),
    ("ro.debuggable", "1"),
    ("ro.secure", "1"),
    ("ro.hardware", "hyperbridge"),
    ("ro.arch", "arm64"),
    ("ro.kernel.qemu", "1"),
    ("ro.boot.qemu", "1"),
    ("persist.sys.timezone", "UTC"),
    ("persist.sys.locale", "en-US"),
    ("sys.boot_completed", "1"),
    ("dev.bootcomplete", "1"),
    ("init.svc.adbd", "stopped"),
];

#[derive(Default, Clone)]
struct PropTree {
    prop_name: Option<String>,
    value: Option<String>,
    children: BTreeMap<String, PropTree>,
}

struct PropArenaNode {
    name: String,
    prop_name: Option<String>,
    value: Option<String>,
    left: Option<u32>,
    right: Option<u32>,
    children: Option<u32>,
}

fn build_prop_bst(entries: &[(String, PropTree)], arena: &mut Vec<PropArenaNode>) -> Option<u32> {
    if entries.is_empty() {
        return None;
    }
    let mid = entries.len() / 2;
    let left = build_prop_bst(&entries[..mid], arena);
    let right = build_prop_bst(&entries[mid + 1..], arena);
    let (name, tree) = &entries[mid];
    let mut child_entries: Vec<(String, PropTree)> = tree
        .children
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    // `find_prop_bt` ordena primeiro por comprimento e depois lexicograficamente.
    child_entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
    let children = build_prop_bst(&child_entries, arena);
    let id = arena.len() as u32;
    arena.push(PropArenaNode {
        name: name.clone(),
        prop_name: tree.prop_name.clone(),
        value: tree.value.clone(),
        left,
        right,
        children,
    });
    Some(id)
}

/// Gera um arquivo `prop_area` válido com as propriedades dadas.
fn build_prop_area(properties: &[(String, String)]) -> Vec<u8> {
    let mut tree = PropTree::default();
    for (name, value) in properties {
        let mut cur = &mut tree;
        for seg in name.split('.') {
            cur = cur.children.entry(seg.to_string()).or_default();
        }
        cur.prop_name = Some(name.clone());
        cur.value = Some(value.clone());
    }
    let mut top: Vec<(String, PropTree)> = tree
        .children
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    top.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
    let mut arena = Vec::new();
    let top_id = build_prop_bst(&top, &mut arena);
    // Layout do data (após o header de 128 B): root prop_bt em offset 0 (24 B).
    let mut node_offsets = vec![0u32; arena.len()];
    let mut prop_offsets = vec![0u32; arena.len()];
    let mut cursor = 24u32;
    for (i, node) in arena.iter().enumerate() {
        node_offsets[i] = cursor;
        cursor += (node.name.len() as u32 + 24) & !3;
        if let Some(name) = &node.prop_name {
            prop_offsets[i] = cursor;
            cursor += (0x60 + name.len() as u32 + 4) & !3;
        }
    }
    let mut data = vec![0u8; cursor as usize];
    // Root prop_bt: namelen=0, prop=0, left=0, right=0, children=topo da BST.
    if let Some(id) = top_id {
        data[16..20].copy_from_slice(&node_offsets[id as usize].to_le_bytes());
    }
    for (i, node) in arena.iter().enumerate() {
        let off = node_offsets[i] as usize;
        let left = node.left.map(|id| node_offsets[id as usize]).unwrap_or(0);
        let right = node.right.map(|id| node_offsets[id as usize]).unwrap_or(0);
        let children = node
            .children
            .map(|id| node_offsets[id as usize])
            .unwrap_or(0);
        let prop = prop_offsets[i];
        data[off..off + 4].copy_from_slice(&(node.name.len() as u32).to_le_bytes());
        data[off + 4..off + 8].copy_from_slice(&prop.to_le_bytes());
        data[off + 8..off + 12].copy_from_slice(&left.to_le_bytes());
        data[off + 12..off + 16].copy_from_slice(&right.to_le_bytes());
        data[off + 16..off + 20].copy_from_slice(&children.to_le_bytes());
        let nb = off + 20;
        data[nb..nb + node.name.len()].copy_from_slice(node.name.as_bytes());
        if let (Some(value), Some(full_name)) = (&node.value, &node.prop_name) {
            let po = prop as usize;
            // serial: comprimento do valor no byte mais alto.
            data[po..po + 4].copy_from_slice(&((value.len() as u32) << 24).to_le_bytes());
            data[po + 4..po + 4 + value.len()].copy_from_slice(value.as_bytes());
            let np = po + 0x60;
            data[np..np + full_name.len()].copy_from_slice(full_name.as_bytes());
        }
    }
    let mut out = vec![0u8; 128];
    out[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
    out[4..8].copy_from_slice(&1u32.to_le_bytes());
    out[8..12].copy_from_slice(&PROP_AREA_MAGIC.to_le_bytes());
    out[12..16].copy_from_slice(&PROP_AREA_VERSION.to_le_bytes());
    out.extend_from_slice(&data);
    out
}

/// Gera `/dev/__properties__/property_info` com uma única contexto (root
/// com context_index=0) apontando para a área de propriedades sintética.
fn build_property_info() -> Vec<u8> {
    let mut buf = vec![0u8; 24]; // PropertyInfoAreaHeader
    let ctx_off = buf.len() as u32;
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    let types_off = buf.len() as u32;
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
    let root_off = buf.len() as u32;
    buf.extend_from_slice(&[0u8; 32]); // TrieNodeInternal
    let entry_off = buf.len() as u32;
    buf.extend_from_slice(&[0u8; 16]); // PropertyEntry
    let empty_off = buf.len() as u32;
    buf.push(0);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
    let ctx_str_off = buf.len() as u32;
    buf.extend_from_slice(SYNTH_PROP_CONTEXT.as_bytes());
    buf.push(0);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
    let type_str_off = buf.len() as u32;
    buf.extend_from_slice(b"string\0");
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
    let size = buf.len() as u32;
    buf[0..4].copy_from_slice(&1u32.to_le_bytes()); // current_version
    buf[4..8].copy_from_slice(&1u32.to_le_bytes()); // minimum_supported_version
    buf[8..12].copy_from_slice(&size.to_le_bytes());
    buf[12..16].copy_from_slice(&ctx_off.to_le_bytes());
    buf[16..20].copy_from_slice(&types_off.to_le_bytes());
    buf[20..24].copy_from_slice(&root_off.to_le_bytes());
    buf[ctx_off as usize + 4..ctx_off as usize + 8].copy_from_slice(&ctx_str_off.to_le_bytes());
    buf[types_off as usize + 4..types_off as usize + 8]
        .copy_from_slice(&type_str_off.to_le_bytes());
    // root TrieNodeInternal.property_entry = entry_off
    buf[root_off as usize..root_off as usize + 4].copy_from_slice(&entry_off.to_le_bytes());
    // PropertyEntry: name vazio, ctx=0, type=0
    buf[entry_off as usize..entry_off as usize + 4].copy_from_slice(&empty_off.to_le_bytes());
    buf[entry_off as usize + 8..entry_off as usize + 12].copy_from_slice(&0u32.to_le_bytes());
    buf[entry_off as usize + 12..entry_off as usize + 16].copy_from_slice(&0u32.to_le_bytes());
    buf
}

fn default_properties() -> Vec<(String, String)> {
    SYNTH_PROPERTIES
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn synthetic_property_file_with(path: &str, properties: &[(String, String)]) -> Option<Vec<u8>> {
    if path == "/dev/__properties__/property_info" {
        return Some(build_property_info());
    }
    if path == "/dev/__properties__/properties_serial" {
        return Some(build_prop_area(&[]));
    }
    if path == format!("/dev/__properties__/{SYNTH_PROP_CONTEXT}") {
        let mut area = build_prop_area(properties);
        area.resize(PROP_AREA_FILE_SIZE, 0);
        return Some(area);
    }
    None
}

#[cfg(test)]
fn synthetic_property_file(path: &str) -> Option<Vec<u8>> {
    synthetic_property_file_with(path, &default_properties())
}

fn synthetic_property_dir() -> Vec<(String, u8)> {
    vec![
        (".".to_string(), DT_DIR),
        ("..".to_string(), DT_DIR),
        ("property_info".to_string(), DT_REG),
        ("properties_serial".to_string(), DT_REG),
        (SYNTH_PROP_CONTEXT.to_string(), DT_REG),
    ]
}

fn synthetic_property_exists(path: &str) -> bool {
    path == "/dev/__properties__"
        || path == "/dev/__properties__/"
        || path == "/dev/__properties__/property_info"
        || path == "/dev/__properties__/properties_serial"
        || path == format!("/dev/__properties__/{SYNTH_PROP_CONTEXT}")
}

/// Segmento `PT_LOAD` de um ELF64 AArch64.
struct ExecSeg {
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

/// ELF64 AArch64 carregável (`ET_EXEC`/`ET_DYN`) já validado.
struct ExecElf {
    etype: u16,
    entry: u64,
    phoff: u64,
    phentsize: u64,
    phnum: u64,
    phdr_vaddr: Option<u64>,
    interp: Option<String>,
    segs: Vec<ExecSeg>,
}

impl ExecElf {
    fn parse(bytes: &[u8]) -> Result<Self, u64> {
        if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
            return Err(ENOEXEC);
        }
        let rd16 = |o: usize| u16::from_le_bytes([bytes[o], bytes[o + 1]]);
        let rd32 = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap());
        let rd64 = |o: usize| u64::from_le_bytes(bytes[o..o + 8].try_into().unwrap());
        let etype = rd16(16);
        if etype != 2 && etype != 3 {
            return Err(ENOEXEC);
        }
        let entry = rd64(24);
        let phoff = rd64(32);
        let phentsize = rd16(54) as u64;
        let phnum = rd16(56) as u64;
        if phentsize < 56
            || phoff
                .checked_add(phentsize.saturating_mul(phnum))
                .is_none_or(|e| e > bytes.len() as u64)
        {
            return Err(ENOEXEC);
        }
        let mut segs = Vec::new();
        let mut phdr_vaddr = None;
        let mut interp = None;
        let mut total: u64 = 0;
        for i in 0..phnum {
            let o = (phoff + i * phentsize) as usize;
            match rd32(o) {
                1 => {
                    let seg = ExecSeg {
                        flags: rd32(o + 4),
                        offset: rd64(o + 8),
                        vaddr: rd64(o + 16),
                        filesz: rd64(o + 32),
                        memsz: rd64(o + 40),
                    };
                    if seg.filesz > seg.memsz
                        || seg
                            .offset
                            .checked_add(seg.filesz)
                            .is_none_or(|e| e > bytes.len() as u64)
                        || seg
                            .vaddr
                            .checked_add(seg.memsz)
                            .is_none_or(|e| e >= (1u64 << 34))
                    {
                        return Err(ENOEXEC);
                    }
                    total = total.saturating_add((seg.memsz + PAGE_MASK) & !PAGE_MASK);
                    if total > (256 << 20) {
                        return Err(ENOMEM);
                    }
                    segs.push(seg);
                }
                3 => {
                    let off = rd64(o + 8) as usize;
                    let sz = rd64(o + 32) as usize;
                    let Some(raw) = bytes.get(off..off.saturating_add(sz)) else {
                        return Err(ENOEXEC);
                    };
                    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                    interp = String::from_utf8(raw[..end].to_vec()).ok();
                }
                6 => phdr_vaddr = Some(rd64(o + 16)),
                _ => {}
            }
        }
        if segs.is_empty() {
            return Err(ENOEXEC);
        }
        Ok(Self {
            etype,
            entry,
            phoff,
            phentsize,
            phnum,
            phdr_vaddr,
            interp,
            segs,
        })
    }

    /// Endereço em memória da tabela de program headers (para `AT_PHDR`).
    fn phdr_va(&self, bias: u64) -> u64 {
        match self.phdr_vaddr {
            Some(v) => v.wrapping_add(bias),
            None => {
                let mut va = self.phoff.wrapping_add(bias);
                for s in &self.segs {
                    if self.phoff >= s.offset && self.phoff < s.offset + s.filesz {
                        va = bias + s.vaddr + (self.phoff - s.offset);
                        break;
                    }
                }
                va
            }
        }
    }

    /// Mapeia os segmentos `PT_LOAD` em `memory` com o `bias` dado e devolve
    /// `(entrada, AT_PHDR)`. Páginas compartilhadas entre segmentos são
    /// mapeadas uma vez (ALL), preenchidas e então re-protegidas.
    fn map_into(
        &self,
        bytes: &[u8],
        bias: u64,
        memory: &mut GuestMemory,
    ) -> Result<(u64, u64), u64> {
        for seg in &self.segs {
            let base = bias.wrapping_add(seg.vaddr);
            let start = base & !PAGE_MASK;
            let end = (base + seg.memsz + PAGE_MASK) & !PAGE_MASK;
            if end <= start || end >= (1u64 << 34) {
                return Err(ENOMEM);
            }
            let mut page = start;
            while page < end {
                if !memory.is_mapped(page)
                    && memory
                        .map_zeroed(page, PAGE_SIZE, PageProtection::ALL)
                        .is_err()
                {
                    return Err(ENOMEM);
                }
                page += PAGE_SIZE;
            }
        }
        for seg in &self.segs {
            let data = &bytes[seg.offset as usize..(seg.offset + seg.filesz) as usize];
            if !data.is_empty() && write_guest(memory, bias + seg.vaddr, data).is_err() {
                return Err(EFAULT);
            }
        }
        for seg in &self.segs {
            let start = (bias + seg.vaddr) & !PAGE_MASK;
            let end = (bias + seg.vaddr + seg.memsz + PAGE_MASK) & !PAGE_MASK;
            if end <= start {
                continue;
            }
            let prot =
                PageProtection::new(seg.flags & 4 != 0, seg.flags & 2 != 0, seg.flags & 1 != 0);
            let _ = memory.protect(start, end - start, prot);
        }
        Ok((bias.wrapping_add(self.entry), self.phdr_va(bias)))
    }
}

/// Resultado de uma tentativa de entrega de sinal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigDelivery {
    /// Frame montado: o handler roda (x0 = sig para ele).
    Frame(u64),
    /// Disposição padrão terminal: a thread/processo morre pelo sinal.
    Terminate(u64),
    /// Sinal de parada (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU): o processo foi
    /// marcado como parado; o driver para as threads via `take_job_requests`.
    Stop(u64),
    /// Ignorado (SIG_IGN/DFL não-terminal) ou apenas pendente (bloqueado).
    Ignored,
}

/// Disposição padrão (SIG_DFL) de terminação no Linux.
fn default_terminates(sig: u64) -> bool {
    matches!(
        sig,
        1 | 2 | 3 | 4 | 6 | 7 | 8 | 9 | 11 | 13 | 15 | 24 | 25 | 31
    )
}

fn normalize_guest_path(base: &str, path: &str) -> Option<String> {
    let mut comps: Vec<&str> = Vec::new();
    if !path.starts_with('/') {
        for comp in base.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." || comp.contains('\\') {
                return None;
            }
            comps.push(comp);
        }
    }
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." || comp.contains('\\') {
            return None;
        }
        comps.push(comp);
    }
    let mut out = String::new();
    for comp in comps {
        out.push('/');
        out.push_str(comp);
    }
    if out.is_empty() {
        out.push('/');
    }
    Some(out)
}

impl MinimalKernel {
    pub fn new() -> Self {
        Self {
            pid: 1000,
            stdout: Vec::new(),
            stderr: Vec::new(),
            unsupported: Vec::new(),
            hle_logs: Vec::new(),
            unsupported_host_calls: Vec::new(),
            call_log: Vec::new(),
            trace_calls: false,
            rng_state: 0x9E37_79B9_7F4A_7C15,
            sysroot: None,
            overlays: Vec::new(),
            files: BTreeMap::new(),
            next_fd: 3,
            active_pid: 1000,
            proc_fd_tables: BTreeMap::new(),
            proc_cmdline: BTreeMap::new(),
            proc_exe: BTreeMap::new(),
            proc_environ: BTreeMap::new(),
            properties: default_properties(),
            proc_mm: BTreeMap::new(),
            next_tid: 1001,
            pending_clones: Vec::new(),
            logical_to_real: BTreeMap::new(),
            real_to_logical: BTreeMap::new(),
            futex_waiters: BTreeMap::new(),
            wake_requests: Vec::new(),
            pending_x0: BTreeMap::new(),
            clear_child_tid: BTreeMap::new(),
            sigactions: BTreeMap::new(),
            sig_masks: BTreeMap::new(),
            sig_pending: BTreeMap::new(),
            sig_altstacks: BTreeMap::new(),
            sigwait_waiters: Vec::new(),
            pi_waiters: BTreeMap::new(),
            robust_heads: BTreeMap::new(),
            thread_pid: BTreeMap::new(),
            processes: BTreeMap::new(),
            proc_pgid: BTreeMap::new(),
            proc_sid: BTreeMap::new(),
            child_events: BTreeMap::new(),
            wait_waiters: Vec::new(),
            wait_id_waiters: Vec::new(),
            proc_stops: BTreeMap::new(),
            job_requests: Vec::new(),
            fork_snapshots: BTreeMap::new(),
            pending_writes: BTreeMap::new(),
            pending_force_writes: BTreeMap::new(),
            android_log_raw: Vec::new(),
            android_logs: Vec::new(),
            terminated_by_signal: None,
            sig_suspend_old: BTreeMap::new(),
            sig_pending_info: BTreeMap::new(),
            sig_queued: BTreeMap::new(),
            pipes: BTreeMap::new(),
            next_pipe_id: 1,
            pending_pipe_ops: BTreeMap::new(),
            pending_splices: BTreeMap::new(),
            pending_tees: BTreeMap::new(),
            pending_vmsplices: BTreeMap::new(),
            eventfds: BTreeMap::new(),
            next_eventfd_id: 1,
            pending_eventfd_ops: BTreeMap::new(),
            signalfds: BTreeMap::new(),
            next_signalfd_id: 1,
            timerfds: BTreeMap::new(),
            next_timerfd_id: 1,
            poll_waiters: Vec::new(),
            epolls: BTreeMap::new(),
            next_epoll_id: 1,
            sockets: BTreeMap::new(),
            next_socket_id: 1,
            unix_bindings: BTreeMap::new(),
            inet_bindings: BTreeMap::new(),
            udp_senders: BTreeMap::new(),
            next_ephemeral_port: 49152,
            pending_accept_ops: BTreeMap::new(),
            thread_names: BTreeMap::new(),
            ancillary: BTreeMap::new(),
            umask: 0o022,
            cwd: "/".to_string(),
            rlimits: BTreeMap::new(),
            start: std::time::Instant::now(),
            virtual_offset_ns: 0,
        }
    }

    /// Define o diretório host que representa `/` para `openat`/`fstat`/
    /// `readlinkat` (ex.: `<...>/aosp-30/sysroot`).
    /// Troca a tabela de fds ativa para o processo `pid` (guardando a atual
    /// em `proc_fd_tables`).
    fn activate_process(&mut self, pid: u64) {
        if self.active_pid == pid {
            return;
        }
        let prev = FdTable {
            files: std::mem::take(&mut self.files),
            next_fd: self.next_fd,
            cwd: std::mem::take(&mut self.cwd),
            umask: self.umask,
            rlimits: std::mem::take(&mut self.rlimits),
        };
        let old = self.active_pid;
        self.proc_fd_tables.insert(old, prev);
        let next = self.proc_fd_tables.remove(&pid).unwrap_or_default();
        self.files = next.files;
        self.next_fd = next.next_fd;
        self.cwd = next.cwd;
        self.umask = next.umask;
        self.rlimits = next.rlimits;
        self.active_pid = pid;
    }

    /// Executa `f` com a tabela de fds do processo `pid` ativa e restaura a
    /// anterior ao terminar.
    fn with_process<R>(&mut self, pid: u64, f: impl FnOnce(&mut Self) -> R) -> R {
        let prev = self.active_pid;
        self.activate_process(pid);
        let r = f(self);
        self.activate_process(prev);
        r
    }

    pub fn with_sysroot(mut self, root: impl Into<PathBuf>) -> Self {
        self.sysroot = Some(root.into());
        self
    }

    /// Registra um overlay de caminho guest (ex.: `/system/lib64/libmain.so`
    /// -> `donor/lib/arm64-v8a/libmain.so`, ou `/data/app` -> diretório do
    /// APK extraído). Prefixos são normalizados e o mais longo vence.
    pub fn with_overlay(
        mut self,
        guest_prefix: impl AsRef<str>,
        host_path: impl Into<PathBuf>,
    ) -> Self {
        let prefix =
            normalize_guest_path("/", guest_prefix.as_ref()).unwrap_or_else(|| "/".to_string());
        self.overlays.push((prefix, host_path.into()));
        self.overlays
            .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        self
    }

    /// Resolve um caminho guest absoluto (ou relativo a um fd de diretório
    /// aberto) dentro do sysroot/overlays. Rejeita `..` e barras invertidas.
    fn resolve_guest_path(&self, dirfd: u64, path: &str) -> Option<PathBuf> {
        let root = self.sysroot.as_ref()?;
        let absolute_or_cwd =
            path.starts_with('/') || dirfd == AT_FDCWD || dirfd == 0xFFFF_FFFF_FFFF_FF9C;
        if !absolute_or_cwd {
            // Suporte simples: fd aberto aponta p/ arquivo/diretório real.
            let of = self.files.get(&dirfd)?;
            let mut out = of.path.clone();
            if out.is_file() {
                out.pop();
            }
            for comp in path.split('/') {
                if comp.is_empty() || comp == "." {
                    continue;
                }
                if comp == ".." || comp.contains('\\') {
                    return None;
                }
                out.push(comp);
            }
            return Some(out);
        }
        let guest_path = if path.starts_with('/') {
            normalize_guest_path("/", path)?
        } else {
            normalize_guest_path(&self.cwd, path)?
        };
        for (prefix, host) in &self.overlays {
            let suffix = if guest_path == *prefix {
                ""
            } else if let Some(rest) = guest_path.strip_prefix(prefix) {
                if let Some(rest) = rest.strip_prefix('/') {
                    rest
                } else {
                    continue;
                }
            } else {
                continue;
            };
            let mut out = host.clone();
            for comp in suffix.split('/') {
                if !comp.is_empty() {
                    out.push(comp);
                }
            }
            return Some(out);
        }
        let mut out = root.clone();
        for comp in guest_path.split('/') {
            if !comp.is_empty() {
                out.push(comp);
            }
        }
        Some(out)
    }

    fn write_bytes(&mut self, fd: u64, data: &[u8]) -> SyscallDisposition {
        match fd {
            1 => {
                self.stdout.extend_from_slice(data);
                ok(data.len() as u64)
            }
            2 => {
                self.stderr.extend_from_slice(data);
                ok(data.len() as u64)
            }
            other => {
                let console = self.files.get(&other).and_then(|of| match of.data {
                    FileData::Console { fd } => Some(fd),
                    _ => None,
                });
                if let Some(cfd) = console {
                    if cfd == 2 {
                        self.stderr.extend_from_slice(data);
                    } else if cfd == 1 {
                        self.stdout.extend_from_slice(data);
                    }
                    return ok(data.len() as u64);
                }
                let Some(of) = self.files.get_mut(&other) else {
                    return err(EBADF);
                };
                match of.write_data(data) {
                    Ok(n) => ok(n as u64),
                    Err(e) => err(Self::io_errno(&e)),
                }
            }
        }
    }

    fn write(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        buf: u64,
        count: u64,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        if count == 0 {
            return ok(0);
        }
        if fd != 1 && fd != 2 && !self.files.contains_key(&fd) {
            return err(EBADF);
        }
        let len = count.min(MAX_IO_BYTES as u64) as usize;
        let mut data = vec![0u8; len];
        if read_guest(memory, buf, &mut data).is_err() {
            return err(EFAULT);
        }
        match self.files.get(&fd).map(|o| &o.data) {
            Some(FileData::Pipe { .. }) => {
                return self.pipe_write(thread_id, fd, data, context, memory);
            }
            Some(FileData::Eventfd { .. }) => {
                return self.eventfd_write(thread_id, fd, &data, count, memory);
            }
            Some(FileData::Signalfd { .. }) | Some(FileData::Timerfd { .. }) => {
                return err(EINVAL);
            }
            Some(FileData::Socket { .. }) => {
                return self.socket_write(thread_id, fd, data, context, memory);
            }
            Some(FileData::Console { fd: cfd }) => {
                if *cfd == 2 {
                    self.stderr.extend_from_slice(&data);
                } else if *cfd == 1 {
                    self.stdout.extend_from_slice(&data);
                }
                return ok(data.len() as u64);
            }
            _ => {}
        }
        self.write_bytes(fd, &data)
    }

    fn writev(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        iov: u64,
        iovcnt: u64,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let cnt = iovcnt.min(64) as usize;
        let mut data = Vec::new();
        for i in 0..cnt {
            let base = iov + (i * 16) as u64;
            let Some(iov_base) = read_guest_u64(memory, base).ok() else {
                return err(EFAULT);
            };
            let Some(iov_len) = read_guest_u64(memory, base + 8).ok() else {
                return err(EFAULT);
            };
            let take = (iov_len as usize).min(MAX_IO_BYTES.saturating_sub(data.len()));
            if take == 0 {
                continue;
            }
            let start = data.len();
            data.resize(start + take, 0);
            if read_guest(memory, iov_base, &mut data[start..]).is_err() {
                return err(EFAULT);
            }
        }
        match self.files.get(&fd).map(|o| &o.data) {
            Some(FileData::Pipe { .. }) => {
                return self.pipe_write(thread_id, fd, data, context, memory);
            }
            Some(FileData::Eventfd { .. }) => {
                let count = data.len() as u64;
                return self.eventfd_write(thread_id, fd, &data, count, memory);
            }
            Some(FileData::Signalfd { .. }) | Some(FileData::Timerfd { .. }) => {
                return err(EINVAL);
            }
            Some(FileData::Socket { .. }) => {
                return self.socket_write(thread_id, fd, data, context, memory);
            }
            Some(FileData::Console { fd: cfd }) => {
                if *cfd == 2 {
                    self.stderr.extend_from_slice(&data);
                } else if *cfd == 1 {
                    self.stdout.extend_from_slice(&data);
                }
                return ok(data.len() as u64);
            }
            _ => {}
        }
        self.write_bytes(fd, &data)
    }

    fn uname(&self, addr: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        let mut out = vec![0u8; UTS_FIELD_LEN * UTS_ENTRIES.len()];
        for (i, field) in UTS_ENTRIES.iter().enumerate() {
            let bytes = field.as_bytes();
            let start = i * UTS_FIELD_LEN;
            out[start..start + bytes.len()].copy_from_slice(bytes);
        }
        if write_guest(memory, addr, &out).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    /// xorshift64* determinístico — suficiente p/ G1 (não é CSPRNG).
    fn next_random_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        for byte in &mut data {
            let mut x = self.rng_state;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.rng_state = x;
            *byte = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
        data
    }

    fn getrandom(&mut self, buf: u64, len: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        let len = len.min(MAX_IO_BYTES as u64) as usize;
        let data = self.next_random_bytes(len);
        if write_guest(memory, buf, &data).is_err() {
            return err(EFAULT);
        }
        ok(len as u64)
    }

    fn getcwd(&self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (buf, size) = (a[0], a[1]);
        if buf == 0 {
            return err(EFAULT);
        }
        let bytes = self.cwd.as_bytes();
        let need = bytes.len() + 1;
        if (size as usize) < need {
            return err(34); // ERANGE
        }
        let mut out = bytes.to_vec();
        out.push(0);
        if write_guest(memory, buf, &out).is_err() {
            return err(EFAULT);
        }
        ok(need as u64)
    }

    fn chdir(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let Some(path) = read_c_string(memory, a[0], MAX_PATH) else {
            return err(EFAULT);
        };
        if path == "/" || path.is_empty() {
            self.cwd = "/".to_string();
            return ok(0);
        }
        match self.resolve_guest_path(AT_FDCWD, &path) {
            Some(host) if host.is_dir() => {
                self.cwd = path;
                ok(0)
            }
            _ => err(ENOENT),
        }
    }

    fn umask(&mut self, mask: u64) -> SyscallDisposition {
        let old = self.umask;
        self.umask = (mask as u32) & 0o777;
        ok(old as u64)
    }

    /// Valores padrão de `rlimit` por recurso (0..=15); `None` = inválido.
    fn rlimit_default(resource: u64) -> Option<(u64, u64)> {
        const UNLIM: u64 = u64::MAX;
        match resource {
            0 => Some((UNLIM, UNLIM)),       // CPU
            1 => Some((UNLIM, UNLIM)),       // FSIZE
            2 => Some((UNLIM, UNLIM)),       // DATA
            3 => Some((8 << 20, UNLIM)),     // STACK
            4 => Some((0, UNLIM)),           // CORE
            5 => Some((UNLIM, UNLIM)),       // RSS
            6 => Some((UNLIM, UNLIM)),       // NPROC
            7 => Some((32768, 32768)),       // NOFILE
            8 => Some((64 << 20, 64 << 20)), // MEMLOCK
            9 => Some((UNLIM, UNLIM)),       // AS
            10 => Some((UNLIM, UNLIM)),      // LOCKS
            11 => Some((15447, 15447)),      // SIGPENDING
            12 => Some((819200, 819200)),    // MSGQUEUE
            13 => Some((40, 40)),            // NICE
            14 => Some((0, 0)),              // RTPRIO
            15 => Some((UNLIM, UNLIM)),      // RTTIME
            _ => None,
        }
    }

    fn rlimit_get(&self, resource: u64) -> Option<(u64, u64)> {
        let def = Self::rlimit_default(resource)?;
        Some(self.rlimits.get(&resource).copied().unwrap_or(def))
    }

    fn getrlimit(&self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let Some((cur, max)) = self.rlimit_get(a[0]) else {
            return err(EINVAL);
        };
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&cur.to_le_bytes());
        out[8..16].copy_from_slice(&max.to_le_bytes());
        if write_guest(memory, a[1], &out).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    fn setrlimit(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        if Self::rlimit_default(a[0]).is_none() {
            return err(EINVAL);
        }
        let mut buf = [0u8; 16];
        if read_guest(memory, a[1], &mut buf).is_err() {
            return err(EFAULT);
        }
        let cur = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let max = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        if cur > max {
            return err(EINVAL);
        }
        self.rlimits.insert(a[0], (cur, max));
        ok(0)
    }

    fn prlimit64(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (pid, resource, new_ptr, old_ptr) = (a[0], a[1], a[2], a[3]);
        if pid != 0 && pid != self.active_pid {
            return err(ESRCH);
        }
        let Some(cur) = self.rlimit_get(resource) else {
            return err(EINVAL);
        };
        if old_ptr != 0 {
            let mut out = [0u8; 16];
            out[0..8].copy_from_slice(&cur.0.to_le_bytes());
            out[8..16].copy_from_slice(&cur.1.to_le_bytes());
            if write_guest(memory, old_ptr, &out).is_err() {
                return err(EFAULT);
            }
        }
        if new_ptr != 0 {
            let mut buf = [0u8; 16];
            if read_guest(memory, new_ptr, &mut buf).is_err() {
                return err(EFAULT);
            }
            let ncur = u64::from_le_bytes(buf[0..8].try_into().unwrap());
            let nmax = u64::from_le_bytes(buf[8..16].try_into().unwrap());
            if ncur > nmax {
                return err(EINVAL);
            }
            self.rlimits.insert(resource, (ncur, nmax));
        }
        ok(0)
    }

    /// `statx(dirfd, path, flags, mask, statxbuf)`: preenche `struct statx`
    /// (256 bytes) com STATX_BASIC_STATS a partir do metadata do sysroot.
    fn statx(&self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (dirfd, pathname, statxbuf) = (a[0], a[1], a[4]);
        let Some(path) = read_c_string(memory, pathname, MAX_PATH) else {
            return err(EFAULT);
        };
        let Some(host) = self.resolve_guest_path(dirfd, &path) else {
            return err(ENOENT);
        };
        let Ok(meta) = std::fs::metadata(&host) else {
            return err(ENOENT);
        };
        let mut st = [0u8; STAT_SIZE];
        fill_stat(&meta, &mut st);
        let size = u64::from_le_bytes(st[48..56].try_into().unwrap());
        let mode = u32::from_le_bytes(st[16..20].try_into().unwrap()) as u16;
        let mut out = [0u8; 256];
        out[0..4].copy_from_slice(&0x7ffu32.to_le_bytes()); // STATX_BASIC_STATS
        out[4..8].copy_from_slice(&(PAGE_SIZE as u32).to_le_bytes()); // stx_blksize
        out[16..20].copy_from_slice(&1u32.to_le_bytes()); // stx_nlink
        out[28..30].copy_from_slice(&mode.to_le_bytes()); // stx_mode
        out[32..40].copy_from_slice(&1u64.to_le_bytes()); // stx_ino
        out[40..48].copy_from_slice(&size.to_le_bytes()); // stx_size
        out[48..56].copy_from_slice(&size.div_ceil(512).to_le_bytes());
        // stx_atime/mtime/ctime: 1700000000 s em 64/80/96.
        for off in [64usize, 80, 96] {
            out[off..off + 8].copy_from_slice(&1_700_000_000i64.to_le_bytes());
        }
        if write_guest(memory, statxbuf, &out).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    fn brk(&mut self, pid: u64, addr: u64) -> SyscallDisposition {
        let m = self.proc_mm.entry(pid).or_default();
        if addr != 0 && addr <= BRK_LIMIT {
            m.brk = addr;
        }
        ok(m.brk)
    }

    /// Valor atual de `brk` do processo (diagnóstico/testes).
    pub fn brk_of(&self, pid: u64) -> u64 {
        self.proc_mm.get(&pid).map(|m| m.brk).unwrap_or(0)
    }

    fn openat(
        &mut self,
        dirfd: u64,
        pathname: u64,
        flags: u64,
        memory: &GuestMemory,
    ) -> SyscallDisposition {
        let Some(path) = read_c_string(memory, pathname, MAX_PATH) else {
            return err(EFAULT);
        };
        let accmode = flags & 3; // 0=RDONLY, 1=WRONLY, 2=RDWR
        let is_path = flags & 0o10000000 != 0; // O_PATH
        let create = flags & 0o100 != 0;
        let excl = flags & 0o200 != 0; // O_EXCL
        let trunc = flags & 0o1000 != 0; // O_TRUNC
        let cloexec = flags & O_CLOEXEC != 0;
        let status = (flags & (O_NONBLOCK | 0o2000)) | accmode; // NONBLOCK|APPEND|accmode
                                                                // Reabrir /proc/self/fd/N (ou /dev/fd/N) duplica o fd indicado.
        if let Some(rest) = path
            .strip_prefix("/proc/self/fd/")
            .or_else(|| path.strip_prefix("/dev/fd/"))
        {
            let Ok(target) = rest.parse::<u64>() else {
                return err(ENOENT);
            };
            let Some(of) = self.files.get(&target) else {
                return err(ENOENT);
            };
            let Ok(mut clone) = of.try_clone() else {
                return err(EIO);
            };
            clone.cloexec = cloexec;
            self.note_dup(&clone);
            let fd = self.next_fd;
            self.next_fd += 1;
            self.files.insert(fd, clone);
            return ok(fd);
        }
        // Área de propriedades virtual (/dev/__properties__) gerada em memória.
        if path == "/dev/__properties__" || path == "/dev/__properties__/" {
            let fd = self.next_fd;
            self.next_fd += 1;
            let mut of = OpenFile::dir(synthetic_property_dir(), PathBuf::from(&path));
            of.cloexec = cloexec;
            self.files.insert(fd, of);
            return ok(fd);
        }
        if let Some(data) = self.property_file(&path) {
            let fd = self.next_fd;
            self.next_fd += 1;
            let mut of = OpenFile::mem(data, PathBuf::from(&path));
            of.cloexec = cloexec;
            self.files.insert(fd, of);
            return ok(fd);
        }
        // /proc/self/* e /proc/self/task/<tid>/* sintéticos (G3).
        if let Some(data) = self.synthetic_proc_file(&path, memory) {
            let fd = self.next_fd;
            self.next_fd += 1;
            let mut of = OpenFile::mem(data, PathBuf::from(&path));
            of.cloexec = cloexec;
            self.files.insert(fd, of);
            return ok(fd);
        }
        if path == "/dev/zero" {
            let fd = self.next_fd;
            self.next_fd += 1;
            let mut of = OpenFile::zero();
            of.cloexec = cloexec;
            self.files.insert(fd, of);
            return ok(fd);
        }
        if path == "/dev/urandom" || path == "/dev/random" {
            let data = self.next_random_bytes(65536);
            let fd = self.next_fd;
            self.next_fd += 1;
            let mut of = OpenFile::mem(data, PathBuf::from(&path));
            of.cloexec = cloexec;
            self.files.insert(fd, of);
            return ok(fd);
        }
        // Dispositivo nulo: o linker abre /dev/null (ou o alias selinux) O_RDWR.
        if path == "/dev/null" || path == "/sys/fs/selinux/null" {
            let dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
            let Ok(file) = std::fs::OpenOptions::new().read(true).write(true).open(dev) else {
                return err(ENOENT);
            };
            let fd = self.next_fd;
            self.next_fd += 1;
            let mut of = OpenFile::host(file, PathBuf::from(&path));
            of.cloexec = cloexec;
            self.files.insert(fd, of);
            return ok(fd);
        }
        if let Some(entries) = self.synthetic_proc_dir(&path) {
            let fd = self.next_fd;
            self.next_fd += 1;
            let mut of = OpenFile::dir(entries, PathBuf::from(&path));
            of.cloexec = cloexec;
            self.files.insert(fd, of);
            return ok(fd);
        }
        let Some(host_path) = self.resolve_guest_path(dirfd, &path) else {
            return err(ENOENT);
        };
        const O_DIRECTORY: u64 = 0o200000;
        if host_path.is_dir() {
            let mut entries: Vec<(String, u8)> =
                vec![(".".to_string(), DT_DIR), ("..".to_string(), DT_DIR)];
            let Ok(rd) = std::fs::read_dir(&host_path) else {
                return err(EACCES);
            };
            let mut names: Vec<(String, u8)> = Vec::new();
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                let dtype = match ent.file_type() {
                    Ok(ft) if ft.is_dir() => DT_DIR,
                    Ok(ft) if ft.is_symlink() => DT_LNK,
                    _ => DT_REG,
                };
                names.push((name, dtype));
            }
            names.sort_by(|a, b| a.0.cmp(&b.0));
            entries.extend(names);
            let fd = self.next_fd;
            self.next_fd += 1;
            let mut of = OpenFile::dir(entries, host_path);
            of.cloexec = cloexec;
            self.files.insert(fd, of);
            return ok(fd);
        }
        if flags & O_DIRECTORY != 0 {
            return err(ENOTDIR);
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(accmode == 0 || accmode == 2 || is_path);
        if accmode == 1 || accmode == 2 || trunc {
            opts.write(true);
        }
        if create && excl {
            opts.write(true).create_new(true);
        } else if create {
            opts.write(true).create(true);
        }
        if trunc {
            opts.truncate(true);
        }
        let file = match opts.open(&host_path) {
            Ok(f) => f,
            Err(e) => {
                return match e.kind() {
                    std::io::ErrorKind::NotFound => err(ENOENT),
                    std::io::ErrorKind::PermissionDenied => err(EACCES),
                    std::io::ErrorKind::AlreadyExists => err(EEXIST),
                    _ => err(EIO),
                }
            }
        };
        let fd = self.next_fd;
        self.next_fd += 1;
        let mut of = OpenFile::host(file, host_path);
        of.guest_path = if path.starts_with('/') {
            PathBuf::from(&path)
        } else {
            let mut g = self.cwd.clone();
            if !g.ends_with('/') {
                g.push('/');
            }
            g.push_str(&path);
            PathBuf::from(g)
        };
        of.status_flags = status;
        of.cloexec = cloexec;
        self.files.insert(fd, of);
        ok(fd)
    }

    fn fcntl(&mut self, fd: u64, cmd: u64, arg: u64) -> SyscallDisposition {
        let is_open = fd <= 2 || self.files.contains_key(&fd);
        if !is_open {
            return err(EBADF);
        }
        match cmd {
            0 | 1030 => {
                // F_DUPFD / F_DUPFD_CLOEXEC
                let new_fd = self.next_fd.max(arg);
                let clone = if let Some(of) = self.files.get(&fd) {
                    let Ok(mut c) = of.try_clone() else {
                        return err(EIO);
                    };
                    c.cloexec = cmd == 1030;
                    Some(c)
                } else if fd <= 2 {
                    let mut c = OpenFile::console(fd);
                    c.cloexec = cmd == 1030;
                    Some(c)
                } else {
                    None
                };
                if let Some(clone) = clone {
                    self.note_dup(&clone);
                    self.files.insert(new_fd, clone);
                }
                self.next_fd = new_fd + 1;
                ok(new_fd)
            }
            1 => {
                // F_GETFD
                if fd <= 2 && !self.files.contains_key(&fd) {
                    ok(0)
                } else {
                    ok(self
                        .files
                        .get(&fd)
                        .map(|o| u64::from(o.cloexec))
                        .unwrap_or(0))
                }
            }
            2 => {
                // F_SETFD: só FD_CLOEXEC (bit 0) é armazenável.
                if let Some(of) = self.files.get_mut(&fd) {
                    of.cloexec = arg & 1 != 0;
                }
                ok(0)
            }
            3 => {
                // F_GETFL: std fds em O_RDWR; arquivos abertos como O_RDONLY;
                // pipes devolvem status_flags (modo de acesso + O_NONBLOCK).
                if fd <= 2 && !self.files.contains_key(&fd) {
                    ok(2)
                } else {
                    match self.files.get(&fd) {
                        Some(of) => ok(of.status_flags),
                        None => err(EBADF),
                    }
                }
            }
            4 => {
                // F_SETFL: preserva o modo de acesso (2 bits baixos) e aplica
                // O_NONBLOCK/O_APPEND/etc.
                if let Some(of) = self.files.get_mut(&fd) {
                    of.status_flags = (of.status_flags & 3) | (arg & !3);
                }
                ok(0)
            }
            F_ADD_SEALS => {
                let Some(of) = self.files.get(&fd) else {
                    return err(EBADF);
                };
                let FileData::Memfd { state } = &of.data else {
                    return err(EINVAL);
                };
                let mut st = state.borrow_mut();
                if !st.allow_sealing {
                    return err(EPERM);
                }
                if arg & !(F_SEAL_ALL as u64) != 0 {
                    return err(EINVAL);
                }
                if st.seals & F_SEAL_SEAL != 0 {
                    return err(EPERM);
                }
                st.seals |= arg as u32;
                ok(0)
            }
            F_GET_SEALS => {
                let Some(of) = self.files.get(&fd) else {
                    return err(EBADF);
                };
                let FileData::Memfd { state } = &of.data else {
                    return err(EINVAL);
                };
                ok(state.borrow().seals as u64)
            }
            _ => ok(0),
        }
    }

    fn dup3(&mut self, oldfd: u64, newfd: u64, flags: u64) -> SyscallDisposition {
        if oldfd == newfd {
            return err(EINVAL);
        }
        if let Some(of) = self.files.get(&oldfd) {
            let Ok(mut clone) = of.try_clone() else {
                return err(EIO);
            };
            clone.cloexec = flags & O_CLOEXEC != 0;
            self.note_dup(&clone);
            self.files.insert(newfd, clone);
            return ok(newfd);
        }
        if oldfd <= 2 {
            // std fd (console) duplicado: cria descrição virtual que escreve
            // no stdout/stderr capturado (ex.: logcat faz dup(1)).
            let mut clone = OpenFile::console(oldfd);
            clone.cloexec = flags & O_CLOEXEC != 0;
            self.files.insert(newfd, clone);
            return ok(newfd);
        }
        err(EBADF)
    }

    fn close(&mut self, fd: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        let owner = self.active_pid;
        match self.files.remove(&fd) {
            Some(of) => {
                self.release_open_file(fd, of, owner);
                self.notify_pollers(memory);
                ok(0)
            }
            None => {
                if fd <= 2 {
                    ok(0)
                } else {
                    err(EBADF)
                }
            }
        }
    }

    fn io_errno(e: &std::io::Error) -> u64 {
        match e.kind() {
            std::io::ErrorKind::NotFound => ENOENT,
            std::io::ErrorKind::PermissionDenied => EPERM,
            std::io::ErrorKind::Unsupported => EOPNOTSUPP,
            std::io::ErrorKind::AlreadyExists => EEXIST,
            _ => EIO,
        }
    }

    /// `mkdirat(dirfd, pathname, mode)`.
    fn mkdirat(&self, a: [u64; 6], memory: &GuestMemory) -> SyscallDisposition {
        let Some(path) = read_c_string(memory, a[1], MAX_PATH) else {
            return err(EFAULT);
        };
        let Some(host) = self.resolve_guest_path(a[0], &path) else {
            return err(ENOENT);
        };
        match std::fs::create_dir(&host) {
            Ok(()) => ok(0),
            Err(e) => err(Self::io_errno(&e)),
        }
    }

    /// `unlinkat(dirfd, pathname, flags)`: `AT_REMOVEDIR` (0x200) → rmdir.
    fn unlinkat(&self, a: [u64; 6], memory: &GuestMemory) -> SyscallDisposition {
        let Some(path) = read_c_string(memory, a[1], MAX_PATH) else {
            return err(EFAULT);
        };
        let Some(host) = self.resolve_guest_path(a[0], &path) else {
            return err(ENOENT);
        };
        let res = if a[2] & 0x200 != 0 {
            std::fs::remove_dir(&host)
        } else {
            std::fs::remove_file(&host)
        };
        match res {
            Ok(()) => ok(0),
            Err(e) => err(Self::io_errno(&e)),
        }
    }

    /// `renameat`/`renameat2` (flags precisa ser 0).
    fn renameat(&self, a: [u64; 6], flags: u64, memory: &GuestMemory) -> SyscallDisposition {
        if flags != 0 {
            return err(EINVAL);
        }
        let Some(old_path) = read_c_string(memory, a[1], MAX_PATH) else {
            return err(EFAULT);
        };
        let Some(new_path) = read_c_string(memory, a[3], MAX_PATH) else {
            return err(EFAULT);
        };
        let Some(old_host) = self.resolve_guest_path(a[0], &old_path) else {
            return err(ENOENT);
        };
        let Some(new_host) = self.resolve_guest_path(a[2], &new_path) else {
            return err(ENOENT);
        };
        match std::fs::rename(&old_host, &new_host) {
            Ok(()) => ok(0),
            Err(e) => err(Self::io_errno(&e)),
        }
    }

    /// Valida um intervalo mapeado p/ chamadas de memória (`madvise`,
    /// `msync`, `mlock`): páginas precisam existir.
    fn check_mapped_range(&self, memory: &GuestMemory, addr: u64, len: u64) -> Result<(), u64> {
        if len == 0 {
            return Ok(());
        }
        let end = addr.checked_add(len).ok_or(EINVAL)?;
        if end < addr {
            return Err(EINVAL);
        }
        let mut page = addr & !PAGE_MASK;
        while page < end {
            if !memory.is_mapped(page) {
                return Err(ENOMEM);
            }
            page = page.checked_add(PAGE_SIZE).ok_or(ENOMEM)?;
        }
        Ok(())
    }

    /// `madvise(addr, len, advice)`: valida páginas mapeadas; no-op (não há
    /// NUMA/reclaim no guest simulado).
    fn madvise(&self, a: [u64; 6], memory: &GuestMemory) -> SyscallDisposition {
        let advice = a[2] as i32;
        const KNOWN: [i32; 25] = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24,
        ];
        if !KNOWN.contains(&advice) {
            return err(EINVAL);
        }
        if a[1] == 0 {
            return ok(0);
        }
        let Some(end) = a[0].checked_add(a[1]) else {
            return err(EINVAL);
        };
        let mut page = a[0] & !PAGE_MASK;
        while page < end {
            if !memory.is_mapped(page) && !self.is_reserved(self.active_pid, page) {
                return err(ENOMEM);
            }
            let Some(next) = page.checked_add(PAGE_SIZE) else {
                return err(ENOMEM);
            };
            page = next;
        }
        ok(0)
    }

    fn msync(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        if let Err(e) = self.check_mapped_range(memory, a[0], a[1]) {
            return err(e);
        }
        if a[1] != 0 {
            let first = a[0] & !PAGE_MASK;
            let end = (a[0].saturating_add(a[1]) + PAGE_MASK) & !PAGE_MASK;
            let pid = self.active_pid;
            let _ = (pid, first, end);
        }
        ok(0)
    }

    fn mlock(&self, a: [u64; 6], memory: &GuestMemory) -> SyscallDisposition {
        match self.check_mapped_range(memory, a[0], a[1]) {
            Ok(()) => ok(0),
            Err(e) => err(e),
        }
    }

    /// `mincore(addr, len, vec)`: 1 para página residente/mapeada, 0 caso
    /// contrário (o kernel só marca páginas mapeadas).
    fn mincore(&self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (addr, len, vec) = (a[0], a[1], a[2]);
        if vec == 0 || addr & PAGE_MASK != 0 {
            return err(EINVAL);
        }
        if len == 0 {
            return ok(0);
        }
        let pages = len.div_ceil(PAGE_SIZE);
        let mut out = vec![0u8; pages as usize];
        for (i, slot) in out.iter_mut().enumerate() {
            let page = addr.wrapping_add((i as u64) * PAGE_SIZE);
            if memory.is_mapped(page) {
                *slot = 1;
            }
        }
        if write_guest(memory, vec, &out).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    /// `truncate(path, length)`.
    fn truncate_path(&self, a: [u64; 6], memory: &GuestMemory) -> SyscallDisposition {
        let Some(path) = read_c_string(memory, a[0], MAX_PATH) else {
            return err(EFAULT);
        };
        let Some(host) = self.resolve_guest_path(AT_FDCWD, &path) else {
            return err(ENOENT);
        };
        let file = match std::fs::OpenOptions::new().write(true).open(&host) {
            Ok(f) => f,
            Err(e) => return err(Self::io_errno(&e)),
        };
        match file.set_len(a[1]) {
            Ok(()) => ok(0),
            Err(e) => err(Self::io_errno(&e)),
        }
    }

    /// `ftruncate(fd, length)`.
    fn ftruncate(&mut self, a: [u64; 6]) -> SyscallDisposition {
        let Some(of) = self.files.get_mut(&a[0]) else {
            return err(EBADF);
        };
        match of.truncate(a[1]) {
            Ok(()) => ok(0),
            Err(e) => err(Self::io_errno(&e)),
        }
    }

    /// `fchmod(fd, mode)`: sem permissões reais; valida o fd.
    fn fchmod(&self, a: [u64; 6]) -> SyscallDisposition {
        if a[0] <= 2 || self.files.contains_key(&a[0]) {
            ok(0)
        } else {
            err(EBADF)
        }
    }

    /// `fchmodat(dirfd, path, mode, flags)`: valida a existência do caminho.
    fn fchmodat(&self, a: [u64; 6], memory: &GuestMemory) -> SyscallDisposition {
        let Some(path) = read_c_string(memory, a[1], MAX_PATH) else {
            return err(EFAULT);
        };
        match self.resolve_guest_path(a[0], &path) {
            Some(p) if p.exists() => ok(0),
            _ => err(ENOENT),
        }
    }

    /// `fsync`/`fdatasync`: sincroniza arquivos host; no-op p/ os virtuais.
    fn fsync_fd(&mut self, fd: u64) -> SyscallDisposition {
        if fd <= 2 && !self.files.contains_key(&fd) {
            return ok(0);
        }
        let Some(of) = self.files.get_mut(&fd) else {
            return err(EBADF);
        };
        match of.sync() {
            Ok(()) => ok(0),
            Err(e) => err(Self::io_errno(&e)),
        }
    }

    /// `pipe2(fds, flags)`: cria um pipe anônimo; devolve `[read_fd, write_fd]`.
    fn pipe2(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let fds_ptr = a[0];
        let full_flags = a[1];
        let flags = full_flags & O_NONBLOCK;
        let cloexec = full_flags & O_CLOEXEC != 0;
        if fds_ptr == 0 {
            return err(EFAULT);
        }
        let pipe_id = self.next_pipe_id;
        self.next_pipe_id += 1;
        let state = PipeState {
            writers: 1,
            readers: 1,
            ..Default::default()
        };
        self.pipes.insert(pipe_id, state);
        let rfd = self.next_fd;
        let wfd = rfd + 1;
        self.next_fd += 2;
        let mut rfile = OpenFile::pipe(pipe_id, false, flags);
        rfile.cloexec = cloexec;
        self.files.insert(rfd, rfile);
        let mut wfile = OpenFile::pipe(pipe_id, true, 1 | flags);
        wfile.cloexec = cloexec;
        self.files.insert(wfd, wfile);
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&(rfd as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(wfd as u32).to_le_bytes());
        if write_guest(memory, fds_ptr, &out).is_err() {
            self.files.remove(&rfd);
            self.files.remove(&wfd);
            self.pipes.remove(&pipe_id);
            return err(EFAULT);
        }
        ok(0)
    }

    /// Registra o wake de um tid lógico com valor de retorno `value` em x0.
    fn wake_with_x0(&mut self, logical: u64, value: i64) {
        let real = self.real_of_logical(logical);
        self.wake_requests.push(real);
        self.pending_x0.insert(logical, value);
    }

    /// `dup`/`F_DUPFD` incrementa a contagem de pontas de pipe/socket.
    fn note_dup(&mut self, of: &OpenFile) {
        if let FileData::Socket { id } = of.data {
            if let Some(st) = self.sockets.get_mut(&id) {
                st.refs += 1;
            }
            return;
        }
        if let FileData::Pipe { pipe_id, write } = of.data {
            if let Some(p) = self.pipes.get_mut(&pipe_id) {
                if write {
                    p.writers += 1;
                } else {
                    p.readers += 1;
                }
            }
            return;
        }
        if let FileData::Epoll { id } = of.data {
            if let Some(e) = self.epolls.get_mut(&id) {
                e.refs += 1;
            }
            return;
        }
        if let FileData::Signalfd { id } = of.data {
            if let Some(s) = self.signalfds.get_mut(&id) {
                s.refs += 1;
            }
            return;
        }
        if let FileData::Timerfd { id } = of.data {
            if let Some(t) = self.timerfds.get_mut(&id) {
                t.refs += 1;
            }
        }
    }

    /// Solta as referências de um fd clonado (descrição interna), sem
    /// remover interesse de epoll de um fd de usuário.
    fn release_open_file_refs(&mut self, of: OpenFile) {
        match of.data {
            FileData::Pipe { pipe_id, write } => self.pipe_close_end(pipe_id, write),
            FileData::Epoll { id } => {
                let remove = if let Some(e) = self.epolls.get_mut(&id) {
                    e.refs = e.refs.saturating_sub(1);
                    e.refs == 0
                } else {
                    false
                };
                if remove {
                    self.epolls.remove(&id);
                }
            }
            FileData::Signalfd { id } => {
                let remove = if let Some(s) = self.signalfds.get_mut(&id) {
                    s.refs = s.refs.saturating_sub(1);
                    s.refs == 0
                } else {
                    false
                };
                if remove {
                    self.signalfds.remove(&id);
                }
            }
            FileData::Timerfd { id } => {
                let remove = if let Some(t) = self.timerfds.get_mut(&id) {
                    t.refs = t.refs.saturating_sub(1);
                    t.refs == 0
                } else {
                    false
                };
                if remove {
                    self.timerfds.remove(&id);
                }
            }
            FileData::Socket { id } => self.socket_close(id),
            _ => {}
        }
    }

    /// Descarta o controle `SCM_RIGHTS` pendente de um canal fechado.
    fn drop_ancillary_channel(&mut self, chan: u64) {
        if let Some(q) = self.ancillary.remove(&chan) {
            for files in q {
                for of in files {
                    self.release_open_file_refs(of);
                }
            }
        }
    }

    /// Clona os fds do processo ativo para uma mensagem `SCM_RIGHTS`,
    /// incrementando refs de pipe/socket/etc já no envio.
    fn clone_sent_fds(&mut self, fds: &[i32]) -> Result<Vec<OpenFile>, u64> {
        let mut files = Vec::with_capacity(fds.len());
        for &fd in fds {
            if fd < 0 {
                return Err(EBADF);
            }
            let Some(of) = self.files.get(&(fd as u64)) else {
                return Err(EBADF);
            };
            let Ok(clone) = of.try_clone() else {
                return Err(EIO);
            };
            files.push(clone);
        }
        for of in &files {
            self.note_dup(of);
        }
        Ok(files)
    }

    /// Libera a descrição `of` associada ao fd `fd` do processo `owner_pid`
    /// (decrementa refs de pipe/socket/epoll e tira o fd dos epolls do dono).
    fn release_open_file(&mut self, fd: u64, of: OpenFile, owner_pid: u64) {
        self.release_open_file_refs(of);
        for e in self.epolls.values_mut() {
            if e.owner_pid == owner_pid {
                e.items.remove(&fd);
            }
        }
    }

    /// Fecha todos os fds de um processo (saída ou morte por sinal).
    fn close_all_process_fds(&mut self, pid: u64, memory: &mut GuestMemory) {
        let table = if self.active_pid == pid {
            for e in self.epolls.values_mut() {
                if e.owner_pid == pid {
                    e.items.clear();
                }
            }
            self.next_fd = 3;
            std::mem::take(&mut self.files)
        } else {
            self.proc_fd_tables
                .remove(&pid)
                .map(|t| t.files)
                .unwrap_or_default()
        };
        for (fd, of) in table {
            self.release_open_file(fd, of, pid);
        }
        self.notify_pollers(memory);
    }

    /// Fecha fds de um processo (líder) morto, mantendo o estado consistente.
    fn close_fds_on_process_death(&mut self, logical: u64, memory: &mut GuestMemory) {
        let pid = self.pid_of(logical);
        if logical == pid {
            self.close_all_process_fds(pid, memory);
        }
    }

    /// Atende waiters de leitura enquanto houver dados (ou EOF: writers == 0).
    /// Para leituras `framed` (datagramas), cada frame é `[len u32][payload]`.
    fn pipe_serve_readers(&mut self, pipe_id: u64, writer_logical: u64, memory: &mut GuestMemory) {
        loop {
            let Some(p) = self.pipes.get(&pipe_id) else {
                return;
            };
            if p.read_waiters.is_empty() {
                return;
            }
            if p.buf.is_empty() && p.writers > 0 {
                return;
            }
            let logical = match self.pipes.get_mut(&pipe_id) {
                Some(p) => p.read_waiters.remove(0),
                None => return,
            };
            let Some(PendingPipeOp::Read {
                buf,
                count,
                framed,
                msg,
            }) = self.pending_pipe_ops.remove(&logical)
            else {
                continue;
            };
            let Some(p) = self.pipes.get_mut(&pipe_id) else {
                return;
            };
            if framed && p.buf.len() < 4 && p.writers > 0 {
                // Frame ainda incompleto: devolve o waiter para a frente.
                p.read_waiters.insert(0, logical);
                self.pending_pipe_ops.insert(
                    logical,
                    PendingPipeOp::Read {
                        buf,
                        count,
                        framed,
                        msg,
                    },
                );
                return;
            }
            let (tmp, n) = Self::pipe_take_data(p, count, framed);
            let same_proc = self.pid_of(logical) == self.pid_of(writer_logical);
            let rv = if let Some(target) = &msg {
                self.deliver_recvmsg(&tmp, target, memory, same_proc)
            } else if !same_proc {
                if n > 0 {
                    self.queue_write(logical, buf, &tmp);
                }
                n as i64
            } else if n > 0 && write_guest(memory, buf, &tmp).is_err() {
                -(EFAULT as i64)
            } else {
                n as i64
            };
            self.wake_with_x0(logical, rv);
        }
    }

    /// Retira dados do buffer de um pipe: modo stream (até `count` bytes) ou
    /// framed (um frame `[len u32][payload]`, truncando em `count`).
    fn pipe_take_data(p: &mut PipeState, count: usize, framed: bool) -> (Vec<u8>, usize) {
        if framed {
            if p.buf.len() < 4 {
                return (Vec::new(), 0);
            }
            let hdr = [p.buf[0], p.buf[1], p.buf[2], p.buf[3]];
            let len = u32::from_le_bytes(hdr) as usize;
            let plen = len.min(p.buf.len() - 4);
            let n = count.min(plen);
            let mut tmp = vec![0u8; n];
            for (i, slot) in tmp.iter_mut().enumerate() {
                *slot = p.buf[4 + i];
            }
            p.buf.drain(..4 + plen);
            (tmp, n)
        } else {
            let n = count.min(p.buf.len());
            let mut tmp = vec![0u8; n];
            for (i, slot) in tmp.iter_mut().enumerate() {
                *slot = p.buf[i];
            }
            p.buf.drain(..n);
            (tmp, n)
        }
    }

    /// Drena escritas bloqueadas conforme há espaço no buffer (FIFO).
    fn pipe_serve_writers(&mut self, pipe_id: u64) {
        loop {
            let Some(p) = self.pipes.get_mut(&pipe_id) else {
                return;
            };
            let Some(&logical) = p.write_waiters.first() else {
                return;
            };
            let Some(PendingPipeOp::Write { remaining, done }) =
                self.pending_pipe_ops.get_mut(&logical)
            else {
                p.write_waiters.remove(0);
                continue;
            };
            let Some(p) = self.pipes.get_mut(&pipe_id) else {
                return;
            };
            if p.readers == 0 {
                // Todas as pontas de leitura fecharam: EPIPE + SIGPIPE pendente.
                p.write_waiters.remove(0);
                if let Some(PendingPipeOp::Write { done, .. }) =
                    self.pending_pipe_ops.remove(&logical)
                {
                    let rv = if done > 0 {
                        done as i64
                    } else {
                        -(EPIPE as i64)
                    };
                    self.wake_with_x0(logical, rv);
                }
                let e = self.sig_pending.entry(logical).or_insert(0);
                *e |= 1u64 << (13 - 1);
                continue;
            }
            let space = PIPE_CAP.saturating_sub(p.buf.len());
            if space == 0 {
                return;
            }
            let take = space.min(remaining.len());
            for &b in &remaining[..take] {
                p.buf.push_back(b);
            }
            *done += take;
            let finished = remaining.len() == take;
            let total = *done;
            if finished {
                p.write_waiters.remove(0);
                self.pending_pipe_ops.remove(&logical);
                self.wake_with_x0(logical, total as i64);
            } else {
                remaining.drain(..take);
                // Qualquer waiter de leitura pode consumir o que acabamos de
                // enfileirar; se consumir, o loop continua com o mesmo waiter.
                return;
            }
        }
    }

    fn pipe_close_end(&mut self, pipe_id: u64, write: bool) {
        let (writers, readers, has_data) = match self.pipes.get_mut(&pipe_id) {
            Some(p) => {
                if write {
                    p.writers = p.writers.saturating_sub(1);
                } else {
                    p.readers = p.readers.saturating_sub(1);
                }
                (p.writers, p.readers, !p.buf.is_empty())
            }
            None => return,
        };
        if write && writers == 0 && !has_data {
            // EOF imediato para leitores bloqueados (buffer vazio).
            self.pipe_serve_readers_no_mem();
        }
        if !write && readers == 0 {
            self.pipe_serve_writers(pipe_id);
        }
        if writers == 0 && readers == 0 {
            self.pipes.remove(&pipe_id);
            self.drop_ancillary_channel(pipe_id);
        }
    }

    /// EOF para leitores bloqueados (sem buffer de dados): acorda com 0.
    fn pipe_serve_readers_no_mem(&mut self) {
        let ids: Vec<u64> = self.pipes.keys().copied().collect();
        for pipe_id in ids {
            while let Some(p) = self.pipes.get_mut(&pipe_id) {
                if p.read_waiters.is_empty() || !p.buf.is_empty() || p.writers > 0 {
                    break;
                }
                let logical = p.read_waiters.remove(0);
                if matches!(
                    self.pending_pipe_ops.get(&logical),
                    Some(PendingPipeOp::Read { .. })
                ) {
                    self.pending_pipe_ops.remove(&logical);
                    self.wake_with_x0(logical, 0);
                }
            }
        }
    }

    fn pipe_read(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        buf: u64,
        count: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let d = self.pipe_read_inner(thread_id, fd, buf, count, memory);
        self.notify_pollers(memory);
        d
    }

    fn pipe_read_inner(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        buf: u64,
        count: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let Some(of) = self.files.get(&fd) else {
            return err(EBADF);
        };
        let FileData::Pipe { pipe_id, write } = of.data else {
            return err(EBADF);
        };
        if write {
            return err(EBADF);
        }
        let nonblock = of.status_flags & O_NONBLOCK != 0;
        self.pipe_read_pipe(thread_id, pipe_id, nonblock, false, buf, count, memory)
    }

    /// Leitura em um pipe por id (compartilhada entre `pipe2` e sockets:
    /// `framed` = datagrama com frames `[len u32][payload]`).
    #[allow(clippy::too_many_arguments)]
    fn pipe_read_pipe(
        &mut self,
        thread_id: GuestThreadId,
        pipe_id: u64,
        nonblock: bool,
        framed: bool,
        buf: u64,
        count: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let count = count.min(MAX_IO_BYTES as u64) as usize;
        let logical = self.logical_tid(thread_id);
        let Some(p) = self.pipes.get_mut(&pipe_id) else {
            return err(EBADF);
        };
        let avail = if framed {
            p.buf.len() >= 4
        } else {
            !p.buf.is_empty()
        };
        if !avail {
            if p.writers == 0 && (!framed || p.buf.len() < 4) {
                return ok(0); // EOF
            }
            if nonblock {
                return err(EAGAIN);
            }
            self.pending_pipe_ops.insert(
                logical,
                PendingPipeOp::Read {
                    buf,
                    count,
                    framed,
                    msg: None,
                },
            );
            p.read_waiters.push(logical);
            return SyscallDisposition::Block {
                token: PendingOpId::from_raw(logical),
            };
        }
        let (tmp, n) = Self::pipe_take_data(p, count, framed);
        if write_guest(memory, buf, &tmp).is_err() {
            return err(EFAULT);
        }
        self.pipe_serve_writers(pipe_id);
        ok(n as u64)
    }

    /// `recvmsg`: como `pipe_read_pipe`, mas entrega nos iovecs do msghdr via
    /// `deliver_recvmsg` (inclusive quando acorda de um bloqueio).
    #[allow(clippy::too_many_arguments)]
    fn pipe_read_pipe_msg(
        &mut self,
        thread_id: GuestThreadId,
        pipe_id: u64,
        nonblock: bool,
        framed: bool,
        max_len: usize,
        target: RecvMsgTarget,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        let Some(p) = self.pipes.get_mut(&pipe_id) else {
            return err(EBADF);
        };
        let avail = if framed {
            p.buf.len() >= 4
        } else {
            !p.buf.is_empty()
        };
        if !avail {
            if p.writers == 0 && (!framed || p.buf.len() < 4) {
                let rv = self.deliver_recvmsg(&[], &target, memory, true);
                return ok(rv as u64);
            }
            if nonblock {
                return err(EAGAIN);
            }
            self.pending_pipe_ops.insert(
                logical,
                PendingPipeOp::Read {
                    buf: 0,
                    count: max_len,
                    framed,
                    msg: Some(target),
                },
            );
            p.read_waiters.push(logical);
            return SyscallDisposition::Block {
                token: PendingOpId::from_raw(logical),
            };
        }
        let (tmp, _n) = Self::pipe_take_data(p, max_len, framed);
        let rv = self.deliver_recvmsg(&tmp, &target, memory, true);
        self.pipe_serve_writers(pipe_id);
        ok(rv as u64)
    }

    /// Espalha `data` nos iovecs do `msghdr` do guest, converte fds pendentes
    /// do canal (`SCM_RIGHTS`) em fds novos e atualiza `msg_flags`/
    /// `msg_controllen`. Devolve a quantidade de bytes entregue (ou -EFAULT).
    fn deliver_recvmsg(
        &mut self,
        data: &[u8],
        target: &RecvMsgTarget,
        memory: &mut GuestMemory,
        direct: bool,
    ) -> i64 {
        let mut writes: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut off = 0usize;
        for &(base, len) in &target.iovs {
            if off >= data.len() {
                break;
            }
            let take = (len as usize).min(data.len() - off);
            if take > 0 {
                writes.push((base, data[off..off + take].to_vec()));
            }
            off += take;
        }
        let mut mh = [0u8; 56];
        if read_guest(memory, target.msg_ptr, &mut mh).is_err() {
            return -(EFAULT as i64);
        }
        let ctrl_ptr = u64::from_le_bytes(mh[32..40].try_into().unwrap());
        let ctrl_len = u64::from_le_bytes(mh[40..48].try_into().unwrap()) as usize;
        let mut flags: i32 = 0;
        let mut written_ctrl = 0usize;
        let sent = self
            .ancillary
            .get_mut(&target.chan)
            .and_then(|q| q.pop_front());
        if let Some(files) = sent {
            let recv_pid = self.pid_of(target.logical);
            let mut newfds: Vec<i32> = Vec::new();
            for mut clone in files {
                let nfd = self.with_process(recv_pid, move |k| {
                    let nfd = k.next_fd;
                    k.next_fd += 1;
                    clone.cloexec = false;
                    k.files.insert(nfd, clone);
                    nfd
                });
                newfds.push(nfd as i32);
            }
            let need = 16 + 4 * newfds.len();
            if ctrl_ptr != 0 && ctrl_len >= need {
                let mut buf = vec![0u8; (need + 7) & !7];
                buf[0..8].copy_from_slice(&(need as u64).to_le_bytes());
                buf[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
                buf[12..16].copy_from_slice(&1i32.to_le_bytes()); // SCM_RIGHTS
                for (i, fd) in newfds.iter().enumerate() {
                    buf[16 + i * 4..20 + i * 4].copy_from_slice(&fd.to_le_bytes());
                }
                writes.push((ctrl_ptr, buf));
                written_ctrl = need;
            } else if need > 0 {
                flags |= 0x8; // MSG_CTRUNC
            }
        }
        writes.push((target.msg_ptr + 48, flags.to_le_bytes().to_vec()));
        writes.push((
            target.msg_ptr + 40,
            (written_ctrl as u64).to_le_bytes().to_vec(),
        ));
        if direct {
            for (addr, bytes) in &writes {
                if write_guest(memory, *addr, bytes).is_err() {
                    return -(EFAULT as i64);
                }
            }
        } else {
            for (addr, bytes) in writes {
                self.queue_write(target.logical, addr, &bytes);
            }
        }
        off as i64
    }

    /// `sendmsg(fd, msg, flags)`: iovecs + controle `SCM_RIGHTS` (fds
    /// enviados). `msg_name` em dgram entrega direto no socket vinculado.
    fn sendmsg(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (fd, msg_ptr) = (a[0], a[1]);
        let (id, datagram, _nonblock) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let mut mh = [0u8; 56];
        if read_guest(memory, msg_ptr, &mut mh).is_err() {
            return err(EFAULT);
        }
        let name_ptr = u64::from_le_bytes(mh[0..8].try_into().unwrap());
        let namelen = u32::from_le_bytes(mh[8..12].try_into().unwrap()) as u64;
        let iov_ptr = u64::from_le_bytes(mh[16..24].try_into().unwrap());
        let iovlen = u64::from_le_bytes(mh[24..32].try_into().unwrap()).min(64) as usize;
        let ctrl_ptr = u64::from_le_bytes(mh[32..40].try_into().unwrap());
        let ctrl_len = u64::from_le_bytes(mh[40..48].try_into().unwrap()).min(4096) as usize;
        let mut data: Vec<u8> = Vec::new();
        for i in 0..iovlen {
            let base = iov_ptr + (i as u64) * 16;
            let Some(b) = read_guest_u64(memory, base).ok() else {
                return err(EFAULT);
            };
            let Some(l) = read_guest_u64(memory, base + 8).ok() else {
                return err(EFAULT);
            };
            let take = (l as usize).min(MAX_IO_BYTES.saturating_sub(data.len()));
            if take == 0 {
                continue;
            }
            let start = data.len();
            data.resize(start + take, 0);
            if read_guest(memory, b, &mut data[start..]).is_err() {
                return err(EFAULT);
            }
        }
        let mut sent_fds: Vec<i32> = Vec::new();
        if ctrl_ptr != 0 && ctrl_len >= 16 {
            let mut cbuf = vec![0u8; ctrl_len];
            if read_guest(memory, ctrl_ptr, &mut cbuf).is_err() {
                return err(EFAULT);
            }
            let mut off = 0usize;
            while off + 16 <= cbuf.len() {
                let clen = u64::from_le_bytes(cbuf[off..off + 8].try_into().unwrap()) as usize;
                let level = i32::from_le_bytes(cbuf[off + 8..off + 12].try_into().unwrap());
                let ty = i32::from_le_bytes(cbuf[off + 12..off + 16].try_into().unwrap());
                if clen < 16 || off + clen > cbuf.len() {
                    break;
                }
                if level == 1 && ty == 1 {
                    let n = (clen - 16) / 4;
                    for k in 0..n {
                        sent_fds.push(i32::from_le_bytes(
                            cbuf[off + 16 + k * 4..off + 20 + k * 4].try_into().unwrap(),
                        ));
                    }
                }
                off += (clen + 7) & !7;
            }
        }
        let len = data.len();
        if self.sockets.get(&id).is_some_and(|s| s.netlink) {
            return self.netlink_send(fd, &data, memory);
        }
        if datagram && name_ptr != 0 {
            let fam = {
                let mut fb = [0u8; 2];
                if read_guest(memory, untag(name_ptr), &mut fb).is_ok() {
                    u16::from_le_bytes(fb)
                } else {
                    1
                }
            };
            if fam == 2 {
                return match Self::read_sockaddr_in(memory, name_ptr, namelen) {
                    Ok(dest) => self.inet_sendto_key(thread_id, fd, dest, &data, memory),
                    Err(e) => err(e),
                };
            }
            match Self::read_sockaddr_key(memory, name_ptr, namelen) {
                Ok(Some(key)) => {
                    let Some(&tid) = self.unix_bindings.get(&key) else {
                        return err(ENOENT);
                    };
                    let Some(tst) = self.sockets.get(&tid) else {
                        return err(ENOENT);
                    };
                    if !tst.datagram || tst.rx_pipe == 0 {
                        return err(ECONNREFUSED);
                    }
                    let rx = tst.rx_pipe;
                    if len + 4 > PIPE_CAP {
                        return err(EMSGSIZE);
                    }
                    let (readers, space) = match self.pipes.get(&rx) {
                        Some(p) => (p.readers, PIPE_CAP.saturating_sub(p.buf.len())),
                        None => return err(ECONNREFUSED),
                    };
                    if readers == 0 {
                        return err(ECONNREFUSED);
                    }
                    if len + 4 > space {
                        return err(EAGAIN);
                    }
                    let files = if !sent_fds.is_empty() {
                        match self.clone_sent_fds(&sent_fds) {
                            Ok(f) => Some(f),
                            Err(e) => return err(e),
                        }
                    } else {
                        None
                    };
                    if let Some(p) = self.pipes.get_mut(&rx) {
                        for b in (len as u32).to_le_bytes() {
                            p.buf.push_back(b);
                        }
                        for &b in &data {
                            p.buf.push_back(b);
                        }
                    }
                    if let Some(files) = files {
                        self.ancillary.entry(rx).or_default().push_back(files);
                    }
                    self.pipe_serve_readers(rx, self.logical_tid(thread_id), memory);
                    self.notify_pollers(memory);
                    return ok(len as u64);
                }
                Ok(None) => {}
                Err(e) => return err(e),
            }
        }
        let tx = self.sockets.get(&id).map(|s| s.tx_pipe).unwrap_or(0);
        let sent_files = if !sent_fds.is_empty() && tx != 0 {
            match self.clone_sent_fds(&sent_fds) {
                Ok(files) => Some(files),
                Err(e) => return err(e),
            }
        } else {
            None
        };
        let pushed = if let Some(files) = sent_files {
            self.ancillary.entry(tx).or_default().push_back(files);
            true
        } else {
            false
        };
        let d = self.socket_write(thread_id, fd, data, context, memory);
        if pushed {
            if let SyscallDisposition::Complete { return_value } = &d {
                if (*return_value as i64) < 0 {
                    if let Some(files) = self.ancillary.get_mut(&tx).and_then(|q| q.pop_back()) {
                        for of in files {
                            self.release_open_file_refs(of);
                        }
                    }
                }
            }
        }
        d
    }

    /// `recvmsg(fd, msg, flags)`: leitura com scatter nos iovecs e recepção de
    /// `SCM_RIGHTS` (fds enviados viram fds novos no receptor).
    fn recvmsg(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (fd, msg_ptr) = (a[0], a[1]);
        let (id, datagram, nonblock) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let Some(st) = self.sockets.get(&id) else {
            return err(EBADF);
        };
        let (rx, read_closed) = (st.rx_pipe, st.read_closed);
        let mut mh = [0u8; 56];
        if read_guest(memory, msg_ptr, &mut mh).is_err() {
            return err(EFAULT);
        }
        let iov_ptr = u64::from_le_bytes(mh[16..24].try_into().unwrap());
        let iovlen = u64::from_le_bytes(mh[24..32].try_into().unwrap()).min(64) as usize;
        let mut iovs: Vec<(u64, u64)> = Vec::new();
        let mut total = 0u64;
        for i in 0..iovlen {
            let base = iov_ptr + (i as u64) * 16;
            let Some(b) = read_guest_u64(memory, base).ok() else {
                return err(EFAULT);
            };
            let Some(l) = read_guest_u64(memory, base + 8).ok() else {
                return err(EFAULT);
            };
            let take = l.min((MAX_IO_BYTES as u64).saturating_sub(total));
            iovs.push((b, take));
            total += take;
        }
        if read_closed {
            let _ = write_guest(memory, msg_ptr + 40, &0u64.to_le_bytes());
            let _ = write_guest(memory, msg_ptr + 48, &0i32.to_le_bytes());
            return ok(0);
        }
        if rx == 0 {
            return err(ENOTCONN);
        }
        let logical = self.logical_tid(thread_id);
        let target = RecvMsgTarget {
            logical,
            msg_ptr,
            iovs,
            chan: rx,
        };
        let d = self.pipe_read_pipe_msg(
            thread_id,
            rx,
            nonblock,
            datagram,
            total as usize,
            target,
            memory,
        );
        self.notify_pollers(memory);
        d
    }

    fn pipe_write(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        data: Vec<u8>,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let d = self.pipe_write_inner(thread_id, fd, data, context, memory);
        self.notify_pollers(memory);
        d
    }

    fn pipe_write_inner(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        data: Vec<u8>,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let Some(of) = self.files.get(&fd) else {
            return err(EBADF);
        };
        let FileData::Pipe { pipe_id, write } = of.data else {
            return err(EBADF);
        };
        if !write {
            return err(EBADF);
        }
        let nonblock = of.status_flags & O_NONBLOCK != 0;
        self.pipe_write_pipe(thread_id, pipe_id, nonblock, data, context, memory)
    }

    /// Escrita em um pipe por id (compartilhada entre `pipe2` e sockets).
    fn pipe_write_pipe(
        &mut self,
        thread_id: GuestThreadId,
        pipe_id: u64,
        nonblock: bool,
        data: Vec<u8>,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let Some(p) = self.pipes.get_mut(&pipe_id) else {
            return err(EBADF);
        };
        if p.readers == 0 {
            return self.sigpipe_or_epipe(thread_id, context, memory);
        }
        if data.is_empty() {
            return ok(0);
        }
        let mut written = 0usize;
        loop {
            let Some(p) = self.pipes.get_mut(&pipe_id) else {
                return err(EBADF);
            };
            let space = PIPE_CAP.saturating_sub(p.buf.len());
            let take = space.min(data.len() - written);
            for &b in &data[written..written + take] {
                p.buf.push_back(b);
            }
            written += take;
            self.pipe_serve_readers(pipe_id, self.logical_tid(thread_id), memory);
            if written == data.len() {
                return ok(written as u64);
            }
            // Sem espaço e sem leitores consumindo: bloqueia (ou EAGAIN).
            let Some(p) = self.pipes.get(&pipe_id) else {
                return err(EPIPE);
            };
            if p.buf.len() < PIPE_CAP {
                // Leitores consumiram e abriram espaço: continua o loop.
                if p.readers == 0 {
                    return self.sigpipe_or_epipe(thread_id, context, memory);
                }
                continue;
            }
            break;
        }
        if written == 0 && nonblock {
            return err(EAGAIN);
        }
        if nonblock {
            return ok(written as u64);
        }
        let logical = self.logical_tid(thread_id);
        let remaining = data[written..].to_vec();
        self.pending_pipe_ops.insert(
            logical,
            PendingPipeOp::Write {
                remaining,
                done: written,
            },
        );
        if let Some(p) = self.pipes.get_mut(&pipe_id) {
            p.write_waiters.push(logical);
        }
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// Cria um `PipeState` com 1 leitor e 1 escritor (canal interno).
    fn new_channel(&mut self) -> u64 {
        let id = self.next_pipe_id;
        self.next_pipe_id += 1;
        self.pipes.insert(
            id,
            PipeState {
                writers: 1,
                readers: 1,
                ..Default::default()
            },
        );
        id
    }

    /// `socketpair(domain, type, protocol, sv)`: AF_UNIX, SOCK_STREAM(1) ou
    /// SOCK_DGRAM(2), com SOCK_NONBLOCK/SOCK_CLOEXEC. Cada endpoint usa dois
    /// canais internos (rx/tx) — o mesmo modelo de bloqueio e readiness dos
    /// pipes (poll/epoll enxergam o socket).
    fn blank_socket(
        &mut self,
        datagram: bool,
        nonblock: bool,
        cloexec: bool,
        inet: bool,
    ) -> (u64, u64) {
        let id = self.next_socket_id;
        self.next_socket_id += 1;
        self.sockets.insert(
            id,
            SocketState {
                rx_pipe: 0,
                tx_pipe: 0,
                rx_owned: false,
                tx_owned: false,
                datagram,
                refs: 1,
                read_closed: false,
                write_closed: false,
                bound_path: None,
                listening: false,
                backlog: 0,
                pending: VecDeque::new(),
                accept_waiters: Vec::new(),
                inet,
                inet_bound: None,
                inet_peer: None,
                logd: false,
                logdr_client: false,
                logdr_stream: false,
                logdr_lids: Vec::new(),
                logdr_pid: None,
                netlink: false,
                nl_proto: 0,
                nl_pid: 0,
                nl_groups: 0,
                property_client: false,
            },
        );
        let fd = self.next_fd;
        self.next_fd += 1;
        let status = 2 | if nonblock { O_NONBLOCK } else { 0 };
        let mut of = OpenFile::socket(id, status);
        of.cloexec = cloexec;
        self.files.insert(fd, of);
        (id, fd)
    }

    /// `socket(domain, type, protocol)`: AF_UNIX, SOCK_STREAM/SOCK_DGRAM,
    /// com SOCK_NONBLOCK/SOCK_CLOEXEC. Socket inicialmente não conectado.
    fn socket_syscall(&mut self, a: [u64; 6]) -> SyscallDisposition {
        let (domain, ty, proto) = (a[0], a[1], a[2]);
        let base = ty & 0xFF;
        if base != 1 && base != 2 && base != 3 && base != 5 {
            return err(EINVAL);
        }
        match domain {
            1 => {
                if proto != 0 {
                    return err(EPROTONOSUPPORT);
                }
                let (_, fd) = self.blank_socket(
                    base == 2 || base == 5,
                    ty & O_NONBLOCK != 0,
                    ty & O_CLOEXEC != 0,
                    false,
                );
                ok(fd)
            }
            2 => {
                let ok_proto = (base == 1 && (proto == 0 || proto == 6))
                    || (base == 2 && (proto == 0 || proto == 17));
                if !ok_proto {
                    return err(EPROTONOSUPPORT);
                }
                let (_, fd) =
                    self.blank_socket(base == 2, ty & O_NONBLOCK != 0, ty & O_CLOEXEC != 0, true);
                ok(fd)
            }
            16 => {
                // AF_NETLINK: suportamos NETLINK_ROUTE (0) virtual.
                if proto > 15 {
                    return err(EPROTONOSUPPORT);
                }
                let (id, fd) =
                    self.blank_socket(true, ty & O_NONBLOCK != 0, ty & O_CLOEXEC != 0, false);
                let rx = self.new_channel();
                if let Some(st) = self.sockets.get_mut(&id) {
                    st.netlink = true;
                    st.nl_proto = proto as u32;
                    st.nl_pid = self.active_pid as u32;
                    st.rx_pipe = rx;
                    st.rx_owned = true;
                }
                ok(fd)
            }
            _ => err(EAFNOSUPPORT),
        }
    }

    fn read_sockaddr_nl(memory: &GuestMemory, addr: u64, len: u64) -> Result<(u32, u32), u64> {
        if addr == 0 {
            return Err(EFAULT);
        }
        if len < 12 {
            return Err(EINVAL);
        }
        let mut b = [0u8; 12];
        if read_guest(memory, untag(addr), &mut b).is_err() {
            return Err(EFAULT);
        }
        if u16::from_le_bytes([b[0], b[1]]) != 16 {
            return Err(EAFNOSUPPORT);
        }
        let pid = u32::from_le_bytes(b[4..8].try_into().unwrap());
        let groups = u32::from_le_bytes(b[8..12].try_into().unwrap());
        Ok((pid, groups))
    }

    fn write_sockaddr_nl(
        memory: &mut GuestMemory,
        addr_ptr: u64,
        addrlen_ptr: u64,
        pid: u32,
        groups: u32,
    ) -> Result<(), u64> {
        if addr_ptr == 0 || addrlen_ptr == 0 {
            return Err(EFAULT);
        }
        let cap = read_guest_u64(memory, addrlen_ptr).unwrap_or(0).min(128) as usize;
        let n = cap.min(12);
        let mut b = [0u8; 12];
        b[0..2].copy_from_slice(&16u16.to_le_bytes());
        b[4..8].copy_from_slice(&pid.to_le_bytes());
        b[8..12].copy_from_slice(&groups.to_le_bytes());
        if write_guest(memory, addr_ptr, &b[..n]).is_err() {
            return Err(EFAULT);
        }
        if write_guest(memory, addrlen_ptr, &(12u32).to_le_bytes()).is_err() {
            return Err(EFAULT);
        }
        Ok(())
    }

    fn nl_attr(buf: &mut Vec<u8>, ty: u16, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        buf.extend(len.to_le_bytes());
        buf.extend(ty.to_le_bytes());
        buf.extend(payload);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    fn nl_msg(ty: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = (16 + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend(len.to_le_bytes());
        out.extend(ty.to_le_bytes());
        out.extend(flags.to_le_bytes());
        out.extend(seq.to_le_bytes());
        out.extend(0u32.to_le_bytes()); // nlmsg_pid = kernel
        out.extend(payload);
        out
    }

    /// Processa uma requisição netlink (NETLINK_ROUTE) e enfileira a resposta
    /// no rx_pipe do próprio socket: dump de links (lo) e endereços IPv4/IPv6.
    fn netlink_send(
        &mut self,
        fd: u64,
        data: &[u8],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let id = match self.socket_check(fd) {
            Ok((id, _, _)) => id,
            Err(e) => return err(e),
        };
        let (rx, proto) = match self.sockets.get(&id) {
            Some(st) if st.netlink => (st.rx_pipe, st.nl_proto),
            Some(_) => return err(EINVAL),
            None => return err(EBADF),
        };
        if rx == 0 {
            return err(ENOTCONN);
        }
        let mut replies: Vec<u8> = Vec::new();
        let mut off = 0usize;
        while off + 16 <= data.len() {
            let mlen = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
            if mlen < 16 || off + mlen > data.len() {
                break;
            }
            let ty = u16::from_le_bytes([data[off + 4], data[off + 5]]);
            let flags = u16::from_le_bytes([data[off + 6], data[off + 7]]);
            let seq = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
            if proto == 0 && matches!(ty, 18 | 22 | 26 | 30) {
                let family = if mlen > 16 { data[off + 16] } else { 0 };
                match ty {
                    18 => {
                        let mut body = Vec::new();
                        body.push(0u8); // family AF_UNSPEC
                        body.push(0u8);
                        body.extend(772u16.to_le_bytes()); // ARPHRD_LOOPBACK
                        body.extend(1i32.to_le_bytes()); // ifindex
                        body.extend(0x49u32.to_le_bytes()); // UP|LOOPBACK|RUNNING
                        body.extend(0u32.to_le_bytes()); // change
                        Self::nl_attr(&mut body, 3, b"lo\0"); // IFLA_IFNAME
                        Self::nl_attr(&mut body, 4, &65536u32.to_le_bytes()); // IFLA_MTU
                        replies.extend(Self::nl_msg(16, 2, seq, &body)); // RTM_NEWLINK
                        replies.extend(Self::nl_msg(3, 2, seq, &0u32.to_le_bytes()));
                    }
                    22 => {
                        let mut body = vec![2u8, 8, 0, 254]; // AF_INET, /8, flags, scope host
                        body.extend(1u32.to_le_bytes());
                        Self::nl_attr(&mut body, 1, &[127, 0, 0, 1]); // IFA_ADDRESS
                        Self::nl_attr(&mut body, 2, &[127, 0, 0, 1]); // IFA_LOCAL
                        Self::nl_attr(&mut body, 3, b"lo\0");
                        replies.extend(Self::nl_msg(20, 2, seq, &body)); // RTM_NEWADDR
                        let mut b6 = vec![10u8, 128, 0, 254]; // AF_INET6, /128, flags, scope host
                        b6.extend(1u32.to_le_bytes());
                        let mut ip6 = [0u8; 16];
                        ip6[15] = 1;
                        Self::nl_attr(&mut b6, 1, &ip6);
                        Self::nl_attr(&mut b6, 2, &ip6);
                        Self::nl_attr(&mut b6, 3, b"lo\0");
                        replies.extend(Self::nl_msg(20, 2, seq, &b6));
                        replies.extend(Self::nl_msg(3, 2, seq, &0u32.to_le_bytes()));
                    }
                    26 | 30 => {
                        if ty == 26 {
                            if family == 0 || family == 2 {
                                // 127.0.0.0/8 dev lo scope link (tabela main).
                                let mut b = vec![2u8, 8, 0, 0, 254, 2, 253, 1];
                                b.extend(0u32.to_le_bytes());
                                Self::nl_attr(&mut b, 1, &[127, 0, 0, 0]); // RTA_DST
                                Self::nl_attr(&mut b, 4, &1u32.to_le_bytes()); // RTA_OIF
                                Self::nl_attr(&mut b, 7, &[127, 0, 0, 1]); // RTA_PREFSRC
                                Self::nl_attr(&mut b, 15, &254u32.to_le_bytes()); // RTA_TABLE
                                replies.extend(Self::nl_msg(24, 2, seq, &b)); // RTM_NEWROUTE
                                                                              // 127.0.0.0/8 local proto kernel scope host.
                                let mut b2 = vec![2u8, 8, 0, 0, 255, 2, 254, 2];
                                b2.extend(0u32.to_le_bytes());
                                Self::nl_attr(&mut b2, 1, &[127, 0, 0, 0]);
                                Self::nl_attr(&mut b2, 4, &1u32.to_le_bytes());
                                Self::nl_attr(&mut b2, 7, &[127, 0, 0, 1]);
                                Self::nl_attr(&mut b2, 15, &255u32.to_le_bytes());
                                replies.extend(Self::nl_msg(24, 2, seq, &b2));
                                // 127.0.0.1/32 local host route.
                                let mut b3 = vec![2u8, 32, 0, 0, 255, 2, 254, 2];
                                b3.extend(0u32.to_le_bytes());
                                Self::nl_attr(&mut b3, 1, &[127, 0, 0, 1]);
                                Self::nl_attr(&mut b3, 4, &1u32.to_le_bytes());
                                Self::nl_attr(&mut b3, 7, &[127, 0, 0, 1]);
                                Self::nl_attr(&mut b3, 15, &255u32.to_le_bytes());
                                replies.extend(Self::nl_msg(24, 2, seq, &b3));
                            }
                            if family == 0 || family == 10 {
                                // ::1/128 local.
                                let mut b6 = vec![10u8, 128, 0, 0, 255, 2, 254, 2];
                                b6.extend(0u32.to_le_bytes());
                                let mut ip6 = [0u8; 16];
                                ip6[15] = 1;
                                Self::nl_attr(&mut b6, 1, &ip6);
                                Self::nl_attr(&mut b6, 4, &1u32.to_le_bytes());
                                Self::nl_attr(&mut b6, 7, &ip6);
                                Self::nl_attr(&mut b6, 15, &255u32.to_le_bytes());
                                replies.extend(Self::nl_msg(24, 2, seq, &b6));
                            }
                        } else if ty == 30 {
                            if family == 0 || family == 2 {
                                let mut body = vec![2u8, 0, 0, 0];
                                body.extend(1i32.to_le_bytes()); // ifindex
                                body.extend(0x80u16.to_le_bytes()); // NUD_PERMANENT
                                body.push(0); // flags
                                body.push(1); // RTN_UNICAST
                                Self::nl_attr(&mut body, 1, &[127, 0, 0, 1]); // NDA_DST
                                Self::nl_attr(&mut body, 2, &[0u8; 6]); // NDA_LLADDR
                                replies.extend(Self::nl_msg(28, 2, seq, &body));
                                // RTM_NEWNEIGH
                            }
                            if family == 0 || family == 10 {
                                let mut body = vec![10u8, 0, 0, 0];
                                body.extend(1i32.to_le_bytes());
                                body.extend(0x80u16.to_le_bytes());
                                body.push(0);
                                body.push(1);
                                let mut ip6 = [0u8; 16];
                                ip6[15] = 1;
                                Self::nl_attr(&mut body, 1, &ip6);
                                Self::nl_attr(&mut body, 2, &[0u8; 6]);
                                replies.extend(Self::nl_msg(28, 2, seq, &body));
                            }
                        }
                        replies.extend(Self::nl_msg(3, 2, seq, &0u32.to_le_bytes()));
                    }
                    _ => {}
                }
            } else if matches!(ty, 18 | 22 | 26 | 30) && proto != 0 {
                // protocolo não roteado: nada
            } else if flags & 4 != 0 {
                // NLM_F_ACK genérico: erro 0.
                let mut body = 4u32.to_le_bytes().to_vec();
                body.extend_from_slice(&data[off..off + 16]);
                replies.extend(Self::nl_msg(2, 0, seq, &body));
            }
            off += (mlen + 3) & !3;
        }
        let need = 4 + replies.len();
        if !replies.is_empty() && need <= PIPE_CAP {
            let can = self
                .pipes
                .get(&rx)
                .is_some_and(|p| p.readers > 0 && need <= PIPE_CAP.saturating_sub(p.buf.len()));
            if can {
                if let Some(p) = self.pipes.get_mut(&rx) {
                    p.buf.extend((replies.len() as u32).to_le_bytes());
                    p.buf.extend(replies.iter().copied());
                }
                self.pipe_serve_readers(rx, self.active_pid, memory);
                self.notify_pollers(memory);
            }
        }
        ok(data.len() as u64)
    }

    /// Lê um `sockaddr_in`: `(ip em ordem de host, porta)`.
    fn read_sockaddr_in(memory: &GuestMemory, addr: u64, addrlen: u64) -> Result<(u32, u16), u64> {
        if addr == 0 {
            return Err(EFAULT);
        }
        if (addrlen as usize) < 8 {
            return Err(EINVAL);
        }
        let mut b = [0u8; 8];
        if read_guest(memory, untag(addr), &mut b).is_err() {
            return Err(EFAULT);
        }
        let fam = u16::from_le_bytes([b[0], b[1]]);
        if fam != 2 {
            return Err(EAFNOSUPPORT);
        }
        let port = u16::from_be_bytes([b[2], b[3]]); // ordem de rede
        let ip = ((b[4] as u32) << 24) | ((b[5] as u32) << 16) | ((b[6] as u32) << 8) | b[7] as u32;
        Ok((ip, port))
    }

    /// Escreve `sockaddr_in` (respeitando/atualizando `*addrlen`).
    fn write_sockaddr_in(
        memory: &mut GuestMemory,
        addr_ptr: u64,
        addrlen_ptr: u64,
        ip: u32,
        port: u16,
    ) -> Result<(), u64> {
        let mut lb = [0u8; 4];
        if read_guest(memory, untag(addrlen_ptr), &mut lb).is_err() {
            return Err(EFAULT);
        }
        let cap = u32::from_le_bytes(lb) as usize;
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&2u16.to_le_bytes());
        buf[2..4].copy_from_slice(&port.to_be_bytes());
        buf[4..8].copy_from_slice(&ip.to_be_bytes());
        let n = cap.min(16);
        if n > 0 && write_guest(memory, untag(addr_ptr), &buf[..n]).is_err() {
            return Err(EFAULT);
        }
        if write_guest(memory, untag(addrlen_ptr), &16u32.to_le_bytes()).is_err() {
            return Err(EFAULT);
        }
        Ok(())
    }

    /// Socket AF_INET vinculado a `(ip, porta)` (exato ou wildcard 0.0.0.0).
    fn find_inet_target(&self, ip: u32, port: u16) -> Option<u64> {
        if let Some(id) = self.inet_bindings.get(&(ip, port)) {
            return Some(*id);
        }
        self.inet_bindings.get(&(0, port)).copied()
    }

    /// Próxima porta efêmera livre (autobind de UDP/TCP cliente).
    fn alloc_ephemeral(&mut self) -> u16 {
        loop {
            let p = self.next_ephemeral_port;
            self.next_ephemeral_port = self.next_ephemeral_port.wrapping_add(1).max(49152);
            if self.find_inet_target(0x7F00_0001, p).is_none() {
                return p;
            }
        }
    }

    /// Autobind efêmero para socket AF_INET (UDP no 1º envio/connect, TCP no
    /// connect): registra `(0.0.0.0, porta)` e cria o canal rx se dgram.
    /// Devolve o endereço remetente `(127.0.0.1, porta)`.
    fn inet_autobind(&mut self, id: u64) -> (u32, u16) {
        let (bound, datagram, rx) = match self.sockets.get(&id) {
            Some(st) => (st.inet_bound, st.datagram, st.rx_pipe),
            None => return (0x7F00_0001, 0),
        };
        if let Some((ip, port)) = bound {
            return (if ip == 0 { 0x7F00_0001 } else { ip }, port);
        }
        let port = self.alloc_ephemeral();
        let need_rx = datagram && rx == 0;
        let new_rx = if need_rx { self.new_channel() } else { 0 };
        if let Some(st) = self.sockets.get_mut(&id) {
            st.inet_bound = Some((0, port));
            if need_rx {
                st.rx_pipe = new_rx;
                st.rx_owned = true;
            }
        }
        self.inet_bindings.insert((0, port), id);
        (0x7F00_0001, port)
    }

    /// `socketpair(domain, type, protocol, sv)`: AF_UNIX, SOCK_STREAM(1) ou
    /// SOCK_DGRAM(2), com SOCK_NONBLOCK/SOCK_CLOEXEC. Cada endpoint usa dois
    /// canais internos (rx/tx) — o mesmo modelo de bloqueio e readiness dos
    /// pipes (poll/epoll enxergam o socket).
    fn socketpair(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (domain, ty, _proto, sv_ptr) = (a[0], a[1], a[2], a[3]);
        if domain != 1 {
            return err(EAFNOSUPPORT);
        }
        let base = ty & 0xFF;
        if base != 1 && base != 2 && base != 5 {
            return err(EINVAL);
        }
        if sv_ptr == 0 {
            return err(EFAULT);
        }
        let datagram = base == 2 || base == 5;
        let nonblock = ty & O_NONBLOCK != 0;
        let p_ab = self.new_channel();
        let p_ba = self.new_channel();
        let sa = self.next_socket_id;
        self.next_socket_id += 1;
        let sb = self.next_socket_id;
        self.next_socket_id += 1;
        let mk = |rx_pipe: u64, tx_pipe: u64| SocketState {
            rx_pipe,
            tx_pipe,
            rx_owned: true,
            tx_owned: true,
            datagram,
            refs: 1,
            read_closed: false,
            write_closed: false,
            bound_path: None,
            listening: false,
            backlog: 0,
            pending: VecDeque::new(),
            accept_waiters: Vec::new(),
            inet: false,
            inet_bound: None,
            inet_peer: None,
            logd: false,
            logdr_client: false,
            logdr_stream: false,
            logdr_lids: Vec::new(),
            logdr_pid: None,
            netlink: false,
            nl_proto: 0,
            nl_pid: 0,
            nl_groups: 0,
            property_client: false,
        };
        self.sockets.insert(sa, mk(p_ba, p_ab));
        self.sockets.insert(sb, mk(p_ab, p_ba));
        let f0 = self.next_fd;
        let f1 = f0 + 1;
        self.next_fd += 2;
        let status = 2 | if nonblock { O_NONBLOCK } else { 0 };
        let cloexec = ty & O_CLOEXEC != 0;
        let mut of0 = OpenFile::socket(sa, status);
        of0.cloexec = cloexec;
        let mut of1 = OpenFile::socket(sb, status);
        of1.cloexec = cloexec;
        self.files.insert(f0, of0);
        self.files.insert(f1, of1);
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        if write_guest(memory, sv_ptr, &out).is_err() {
            self.files.remove(&f0);
            self.files.remove(&f1);
            self.sockets.remove(&sa);
            self.sockets.remove(&sb);
            self.pipes.remove(&p_ab);
            self.pipes.remove(&p_ba);
            return err(EFAULT);
        }
        ok(0)
    }

    /// Lê um `sockaddr_un`: `Ok(None)` = endereço sem nome, `Some("\\0...")`
    /// abstrato, `Some("/caminho")` pathname.
    fn read_sockaddr_key(
        memory: &GuestMemory,
        addr: u64,
        addrlen: u64,
    ) -> Result<Option<String>, u64> {
        if addr == 0 {
            return Err(EFAULT);
        }
        let len = (addrlen as usize).min(110);
        if len < 2 {
            return Ok(None);
        }
        let mut b = vec![0u8; len];
        if read_guest(memory, untag(addr), &mut b).is_err() {
            return Err(EFAULT);
        }
        let fam = u16::from_le_bytes([b[0], b[1]]);
        if fam != 1 {
            return Err(EAFNOSUPPORT);
        }
        if len == 2 {
            return Ok(None);
        }
        let path = &b[2..];
        if path[0] == 0 {
            let mut end = path.len();
            while end > 0 && path[end - 1] == 0 {
                end -= 1;
            }
            if end == 0 {
                return Ok(None);
            }
            let mut s = String::from("\0");
            s.push_str(&String::from_utf8_lossy(&path[..end]));
            Ok(Some(s))
        } else {
            let end = path.iter().position(|&c| c == 0).unwrap_or(path.len());
            Ok(Some(String::from_utf8_lossy(&path[..end]).to_string()))
        }
    }

    /// Escreve um `sockaddr_un` no guest (respeitando `*addrlen` de entrada;
    /// atualiza `*addrlen` com o tamanho real).
    fn write_sockaddr_un(
        memory: &mut GuestMemory,
        addr_ptr: u64,
        addrlen_ptr: u64,
        key: &str,
    ) -> Result<(), u64> {
        let mut lb = [0u8; 4];
        if read_guest(memory, untag(addrlen_ptr), &mut lb).is_err() {
            return Err(EFAULT);
        }
        let cap = u32::from_le_bytes(lb) as usize;
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&1u16.to_le_bytes());
        if let Some(rest) = key.strip_prefix('\0') {
            buf.extend_from_slice(rest.as_bytes());
        } else if !key.is_empty() {
            buf.extend_from_slice(key.as_bytes());
            buf.push(0);
        }
        let n = cap.min(buf.len());
        if n > 0 && write_guest(memory, untag(addr_ptr), &buf[..n]).is_err() {
            return Err(EFAULT);
        }
        if write_guest(
            memory,
            untag(addrlen_ptr),
            &(buf.len() as u32).to_le_bytes(),
        )
        .is_err()
        {
            return Err(EFAULT);
        }
        Ok(())
    }

    /// `bind(fd, addr, addrlen)`: vincula um socket AF_UNIX a um caminho
    /// (pathname ou abstrato) no namespace virtual do kernel.
    fn bind(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (fd, addr, addrlen) = (a[0], a[1], a[2]);
        let (id, datagram, _) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        if self.sockets.get(&id).is_some_and(|s| s.netlink) {
            let (pid, groups) = match Self::read_sockaddr_nl(memory, addr, addrlen) {
                Ok(v) => v,
                Err(e) => return err(e),
            };
            if let Some(st) = self.sockets.get_mut(&id) {
                if pid != 0 {
                    st.nl_pid = pid;
                }
                st.nl_groups = groups;
            }
            return ok(0);
        }
        let is_inet = self.sockets.get(&id).map(|s| s.inet).unwrap_or(false);
        if is_inet {
            let (ip, mut port) = match Self::read_sockaddr_in(memory, addr, addrlen) {
                Ok(v) => v,
                Err(e) => return err(e),
            };
            const LOOPBACK: u32 = 0x7F00_0001;
            if ip != 0 && ip != LOOPBACK {
                return err(EADDRNOTAVAIL);
            }
            if port == 0 {
                port = self.alloc_ephemeral();
            }
            let taken = self.inet_bindings.contains_key(&(ip, port))
                || (ip == 0 && self.inet_bindings.keys().any(|&(_, p)| p == port))
                || self.inet_bindings.contains_key(&(0, port));
            if taken {
                return err(EADDRINUSE);
            }
            let need_rx = {
                let Some(st) = self.sockets.get(&id) else {
                    return err(EBADF);
                };
                if st.inet_bound.is_some() || st.bound_path.is_some() {
                    return err(EINVAL);
                }
                datagram && st.rx_pipe == 0
            };
            let rx = if need_rx { self.new_channel() } else { 0 };
            if let Some(st) = self.sockets.get_mut(&id) {
                st.inet_bound = Some((ip, port));
                if need_rx {
                    st.rx_pipe = rx;
                    st.rx_owned = true;
                }
            }
            self.inet_bindings.insert((ip, port), id);
            return ok(0);
        }
        let key = match Self::read_sockaddr_key(memory, addr, addrlen) {
            Ok(Some(k)) => k,
            Ok(None) => format!("\0auto-{id}"),
            Err(e) => return err(e),
        };
        if self.unix_bindings.contains_key(&key) {
            return err(EADDRINUSE);
        }
        let need_rx = {
            let Some(st) = self.sockets.get(&id) else {
                return err(EBADF);
            };
            if st.bound_path.is_some() {
                return err(EINVAL);
            }
            datagram && st.rx_pipe == 0
        };
        let rx = if need_rx { self.new_channel() } else { 0 };
        if let Some(st) = self.sockets.get_mut(&id) {
            st.bound_path = Some(key.clone());
            if need_rx {
                st.rx_pipe = rx;
                st.rx_owned = true;
            }
        }
        self.unix_bindings.insert(key, id);
        ok(0)
    }

    /// `listen(fd, backlog)`: socket stream vinculado passa a aceitar conexões.
    fn listen(&mut self, a: [u64; 6]) -> SyscallDisposition {
        let (fd, backlog) = (a[0], a[1]);
        let (id, datagram, _) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        if datagram {
            return err(EINVAL);
        }
        let Some(st) = self.sockets.get_mut(&id) else {
            return err(EBADF);
        };
        if st.bound_path.is_none() && st.inet_bound.is_none() {
            return err(EINVAL);
        }
        st.listening = true;
        st.backlog = (backlog as usize).clamp(1, 128);
        ok(0)
    }

    /// Entrega conexões pendentes a `accept` bloqueados (FIFO).
    fn serve_accept(&mut self, listener: u64, memory: &mut GuestMemory) {
        loop {
            let (logical, op) = {
                let Some(st) = self.sockets.get(&listener) else {
                    return;
                };
                let Some(&logical) = st.accept_waiters.first() else {
                    return;
                };
                if st.pending.is_empty() {
                    return;
                }
                let Some(op) = self.pending_accept_ops.remove(&logical) else {
                    if let Some(st) = self.sockets.get_mut(&listener) {
                        st.accept_waiters.remove(0);
                    }
                    continue;
                };
                (logical, op)
            };
            let sid = match self.sockets.get_mut(&listener).and_then(|st| {
                st.accept_waiters.remove(0);
                st.pending.pop_front()
            }) {
                Some(sid) => sid,
                None => return,
            };
            let status = 2 | if op.flags & O_NONBLOCK != 0 {
                O_NONBLOCK
            } else {
                0
            };
            let cloexec = op.flags & O_CLOEXEC != 0;
            let target_pid = self.pid_of(logical);
            let fd = self.with_process(target_pid, |k| {
                let fd = k.next_fd;
                k.next_fd += 1;
                let mut of = OpenFile::socket(sid, status);
                of.cloexec = cloexec;
                k.files.insert(fd, of);
                fd
            });
            if op.addr_ptr != 0 && op.addrlen_ptr != 0 {
                self.write_accept_addr(sid, op.addr_ptr, op.addrlen_ptr, memory);
            }
            self.wake_with_x0(logical, fd as i64);
        }
    }

    /// `accept`/`accept4(fd, addr, addrlen, flags)`.
    fn accept_impl(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        addr_ptr: u64,
        addrlen_ptr: u64,
        flags: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (id, datagram, nonblock) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let (listening, pending) = match self.sockets.get_mut(&id) {
            Some(st) if st.listening && !datagram => (true, st.pending.pop_front()),
            Some(_) => (false, None),
            None => return err(EBADF),
        };
        if !listening {
            return err(EINVAL);
        }
        if let Some(sid) = pending {
            let new_fd = self.next_fd;
            self.next_fd += 1;
            let status = 2 | if flags & O_NONBLOCK != 0 {
                O_NONBLOCK
            } else {
                0
            };
            let mut of = OpenFile::socket(sid, status);
            of.cloexec = flags & O_CLOEXEC != 0;
            self.files.insert(new_fd, of);
            if addr_ptr != 0 && addrlen_ptr != 0 {
                self.write_accept_addr(sid, addr_ptr, addrlen_ptr, memory);
            }
            self.notify_pollers(memory);
            return ok(new_fd);
        }
        if nonblock || flags & O_NONBLOCK != 0 {
            return err(EAGAIN);
        }
        let logical = self.logical_tid(thread_id);
        self.pending_accept_ops.insert(
            logical,
            PendingAccept {
                addr_ptr,
                addrlen_ptr,
                flags,
            },
        );
        if let Some(st) = self.sockets.get_mut(&id) {
            st.accept_waiters.push(logical);
        }
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// Escreve o endereço do peer no buffer de `accept` (AF_INET ou AF_UNIX).
    fn write_accept_addr(
        &mut self,
        sid: u64,
        addr_ptr: u64,
        addrlen_ptr: u64,
        memory: &mut GuestMemory,
    ) {
        let info = self.sockets.get(&sid).map(|st| (st.inet, st.inet_peer));
        match info {
            Some((true, Some((ip, port)))) => {
                let _ = Self::write_sockaddr_in(memory, addr_ptr, addrlen_ptr, ip, port);
            }
            Some((true, None)) => {
                let _ = Self::write_sockaddr_in(memory, addr_ptr, addrlen_ptr, 0x7F00_0001, 0);
            }
            _ => {
                let _ = Self::write_sockaddr_un(memory, addr_ptr, addrlen_ptr, "");
            }
        }
    }

    /// `connect` para AF_INET: STREAM enfileira endpoint no listener;
    /// DGRAM define o peer (autobind efêmero).
    fn connect_inet(
        &mut self,
        id: u64,
        datagram: bool,
        ip_port: (u32, u16),
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        const LOOPBACK: u32 = 0x7F00_0001;
        let (ip, port) = ip_port;
        if datagram {
            let need_rx = self
                .sockets
                .get(&id)
                .map(|s| s.rx_pipe == 0)
                .unwrap_or(false);
            let rx = if need_rx { self.new_channel() } else { 0 };
            if let Some(st) = self.sockets.get_mut(&id) {
                if need_rx {
                    st.rx_pipe = rx;
                    st.rx_owned = true;
                }
                st.tx_pipe = 0;
                st.tx_owned = false;
                st.inet_peer = Some((ip, port));
                st.write_closed = false;
            }
            // tx efetivo do dgram conectado é resolvido no envio via peer.
            return ok(0);
        }
        if ip != 0 && ip != LOOPBACK {
            return err(EHOSTUNREACH);
        }
        let Some(target_id) = self.find_inet_target(ip, port) else {
            return err(ECONNREFUSED);
        };
        let (t_dgram, t_listening, t_pending, t_backlog, t_bound) =
            match self.sockets.get(&target_id) {
                Some(st) => (
                    st.datagram,
                    st.listening,
                    st.pending.len(),
                    st.backlog,
                    st.inet_bound,
                ),
                None => return err(ECONNREFUSED),
            };
        if t_dgram || !t_listening {
            return err(ECONNREFUSED);
        }
        if t_pending >= t_backlog {
            return err(ECONNREFUSED);
        }
        if self
            .sockets
            .get(&id)
            .map(|s| s.rx_pipe != 0)
            .unwrap_or(false)
        {
            return err(EISCONN);
        }
        let client_addr = self.inet_autobind(id);
        let listener_addr = t_bound.unwrap_or((ip, port));
        let p_cs = self.new_channel();
        let p_sc = self.new_channel();
        let sid = self.next_socket_id;
        self.next_socket_id += 1;
        self.sockets.insert(
            sid,
            SocketState {
                rx_pipe: p_cs,
                tx_pipe: p_sc,
                rx_owned: true,
                tx_owned: true,
                datagram: false,
                refs: 1,
                read_closed: false,
                write_closed: false,
                bound_path: None,
                listening: false,
                backlog: 0,
                pending: VecDeque::new(),
                accept_waiters: Vec::new(),
                inet: true,
                inet_bound: Some(listener_addr),
                inet_peer: Some(client_addr),
                logd: false,
                logdr_client: false,
                logdr_stream: false,
                logdr_lids: Vec::new(),
                logdr_pid: None,
                netlink: false,
                nl_proto: 0,
                nl_pid: 0,
                nl_groups: 0,
                property_client: false,
            },
        );
        if let Some(st) = self.sockets.get_mut(&id) {
            st.rx_pipe = p_sc;
            st.tx_pipe = p_cs;
            st.rx_owned = true;
            st.tx_owned = true;
            st.read_closed = false;
            st.write_closed = false;
            st.inet_peer = Some((if ip == 0 { LOOPBACK } else { ip }, port));
        }
        if let Some(lst) = self.sockets.get_mut(&target_id) {
            lst.pending.push_back(sid);
        }
        self.serve_accept(target_id, memory);
        self.notify_pollers(memory);
        ok(0)
    }

    /// `connect(fd, addr, addrlen)`: stream → enfileira endpoint no listener
    /// (acordando `accept`); dgram → define o peer (tx aponta p/ o rx do alvo).
    fn connect(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (fd, addr, addrlen) = (a[0], a[1], a[2]);
        let (id, datagram, _) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        if self.sockets.get(&id).is_some_and(|s| s.netlink) {
            return match Self::read_sockaddr_nl(memory, addr, addrlen) {
                Ok((pid, groups)) => {
                    if let Some(st) = self.sockets.get_mut(&id) {
                        if pid != 0 {
                            st.nl_pid = pid;
                        }
                        st.nl_groups = groups;
                    }
                    ok(0)
                }
                Err(e) => err(e),
            };
        }
        let is_inet = self.sockets.get(&id).map(|s| s.inet).unwrap_or(false);
        if is_inet {
            return match Self::read_sockaddr_in(memory, addr, addrlen) {
                Ok(ip_port) => self.connect_inet(id, datagram, ip_port, memory),
                Err(e) => err(e),
            };
        }
        let key = match Self::read_sockaddr_key(memory, addr, addrlen) {
            Ok(Some(k)) => k,
            Ok(None) => return err(EINVAL),
            Err(e) => return err(e),
        };
        // property service virtual: /dev/socket/property_service (stream).
        if key == "/dev/socket/property_service" {
            let rx = self.new_channel();
            if let Some(p) = self.pipes.get_mut(&rx) {
                p.writers = 0; // poll do cliente vê POLLHUP = sucesso no protocolo antigo
            }
            let Some(st) = self.sockets.get_mut(&id) else {
                return err(EBADF);
            };
            st.rx_pipe = rx;
            st.rx_owned = true;
            st.tx_pipe = 0;
            st.tx_owned = false;
            st.read_closed = false;
            st.write_closed = false;
            st.property_client = true;
            st.bound_path = Some(key);
            return ok(0);
        }
        // logd virtual: cliente leitor /dev/socket/logdr (SOCK_SEQPACKET).
        if key == "/dev/socket/logdr" {
            let rx = self.new_channel();
            // writers=1: `dumpAndClose` zera no comando; `stream` mantém
            // aberto para novos frames do logd.
            let Some(st) = self.sockets.get_mut(&id) else {
                return err(EBADF);
            };
            st.rx_pipe = rx;
            st.rx_owned = true;
            st.tx_pipe = 0;
            st.tx_owned = false;
            st.read_closed = false;
            st.write_closed = false;
            st.logdr_client = true;
            st.bound_path = Some(key);
            return ok(0);
        }
        // logd virtual: aceita datagramas de log em /dev/socket/logdw.
        if datagram && Self::is_logd_path(&key) {
            let Some(st) = self.sockets.get_mut(&id) else {
                return err(EBADF);
            };
            st.logd = true;
            st.bound_path = Some(key);
            return ok(0);
        }
        let Some(&target_id) = self.unix_bindings.get(&key) else {
            return err(ENOENT);
        };
        let Some(tst) = self.sockets.get(&target_id) else {
            return err(ECONNREFUSED);
        };
        let (t_dgram, t_rx, t_listening, t_pending, t_backlog) = (
            tst.datagram,
            tst.rx_pipe,
            tst.listening,
            tst.pending.len(),
            tst.backlog,
        );
        if datagram {
            if !t_dgram || t_rx == 0 {
                return err(ECONNREFUSED);
            }
            // Cria um rx próprio se o cliente ainda não tem (p/ respostas).
            let need_rx = self
                .sockets
                .get(&id)
                .map(|s| s.rx_pipe == 0)
                .unwrap_or(false);
            let rx = if need_rx { self.new_channel() } else { 0 };
            let Some(st) = self.sockets.get_mut(&id) else {
                return err(EBADF);
            };
            if need_rx {
                st.rx_pipe = rx;
                st.rx_owned = true;
            }
            st.tx_pipe = t_rx;
            st.tx_owned = false;
            st.write_closed = false;
            return ok(0);
        }
        if t_dgram || !t_listening {
            return err(ECONNREFUSED);
        }
        if t_pending >= t_backlog {
            return err(ECONNREFUSED);
        }
        if self
            .sockets
            .get(&id)
            .map(|s| s.rx_pipe != 0)
            .unwrap_or(false)
        {
            return err(EISCONN);
        }
        let p_cs = self.new_channel();
        let p_sc = self.new_channel();
        let sid = self.next_socket_id;
        self.next_socket_id += 1;
        self.sockets.insert(
            sid,
            SocketState {
                rx_pipe: p_cs,
                tx_pipe: p_sc,
                rx_owned: true,
                tx_owned: true,
                datagram: false,
                refs: 1,
                read_closed: false,
                write_closed: false,
                bound_path: None,
                listening: false,
                backlog: 0,
                pending: VecDeque::new(),
                accept_waiters: Vec::new(),
                inet: false,
                inet_bound: None,
                inet_peer: None,
                logd: false,
                logdr_client: false,
                logdr_stream: false,
                logdr_lids: Vec::new(),
                logdr_pid: None,
                netlink: false,
                nl_proto: 0,
                nl_pid: 0,
                nl_groups: 0,
                property_client: false,
            },
        );
        {
            let Some(st) = self.sockets.get_mut(&id) else {
                return err(EBADF);
            };
            st.rx_pipe = p_sc;
            st.tx_pipe = p_cs;
            st.rx_owned = true;
            st.tx_owned = true;
            st.read_closed = false;
            st.write_closed = false;
        }
        if let Some(lst) = self.sockets.get_mut(&target_id) {
            lst.pending.push_back(sid);
        }
        self.serve_accept(target_id, memory);
        self.notify_pollers(memory);
        ok(0)
    }

    fn getsockname(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (fd, addr_ptr, addrlen_ptr) = (a[0], a[1], a[2]);
        let (id, _, _) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        if let Some((pid, groups)) = self
            .sockets
            .get(&id)
            .and_then(|st| st.netlink.then_some((st.nl_pid, st.nl_groups)))
        {
            return match Self::write_sockaddr_nl(memory, addr_ptr, addrlen_ptr, pid, groups) {
                Ok(()) => ok(0),
                Err(e) => err(e),
            };
        }
        let inet_info = self
            .sockets
            .get(&id)
            .map(|st| (st.inet, st.inet_bound))
            .unwrap_or((false, None));
        if inet_info.0 {
            if addr_ptr == 0 || addrlen_ptr == 0 {
                return err(EFAULT);
            }
            let (ip, port) = inet_info.1.unwrap_or((0, 0));
            return match Self::write_sockaddr_in(memory, addr_ptr, addrlen_ptr, ip, port) {
                Ok(()) => ok(0),
                Err(e) => err(e),
            };
        }
        let key = self
            .sockets
            .get(&id)
            .and_then(|st| st.bound_path.clone())
            .unwrap_or_default();
        if addr_ptr == 0 || addrlen_ptr == 0 {
            return err(EFAULT);
        }
        match Self::write_sockaddr_un(memory, addr_ptr, addrlen_ptr, &key) {
            Ok(()) => ok(0),
            Err(e) => err(e),
        }
    }

    fn getpeername(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (fd, addr_ptr, addrlen_ptr) = (a[0], a[1], a[2]);
        let (id, datagram, _) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let inet_info = self
            .sockets
            .get(&id)
            .map(|st| (st.inet, st.inet_peer))
            .unwrap_or((false, None));
        if inet_info.0 {
            let Some((ip, port)) = inet_info.1 else {
                return err(ENOTCONN);
            };
            if addr_ptr == 0 || addrlen_ptr == 0 {
                return err(EFAULT);
            }
            return match Self::write_sockaddr_in(memory, addr_ptr, addrlen_ptr, ip, port) {
                Ok(()) => ok(0),
                Err(e) => err(e),
            };
        }
        let connected = self
            .sockets
            .get(&id)
            .map(|st| {
                if datagram {
                    st.tx_pipe != 0
                } else {
                    st.rx_pipe != 0 && st.tx_owned
                }
            })
            .unwrap_or(false);
        if !connected {
            return err(ENOTCONN);
        }
        if addr_ptr == 0 || addrlen_ptr == 0 {
            return err(EFAULT);
        }
        match Self::write_sockaddr_un(memory, addr_ptr, addrlen_ptr, "") {
            Ok(()) => ok(0),
            Err(e) => err(e),
        }
    }

    /// Valida que `fd` é um socket aberto: `(id, datagram, nonblock)`.
    fn socket_check(&self, fd: u64) -> Result<(u64, bool, bool), u64> {
        let Some(of) = self.files.get(&fd) else {
            return Err(EBADF);
        };
        let FileData::Socket { id } = of.data else {
            return Err(ENOTSOCK);
        };
        let Some(st) = self.sockets.get(&id) else {
            return Err(EBADF);
        };
        Ok((id, st.datagram, of.status_flags & O_NONBLOCK != 0))
    }

    fn socket_close(&mut self, id: u64) {
        let Some(st) = self.sockets.get_mut(&id) else {
            return;
        };
        st.refs = st.refs.saturating_sub(1);
        if st.refs > 0 {
            return;
        }
        let st = self.sockets.remove(&id).unwrap();
        self.unix_bindings.retain(|_, v| *v != id);
        self.inet_bindings.retain(|_, v| *v != id);
        self.udp_senders.remove(&st.rx_pipe);
        // Acorda accepts bloqueados deste listener com EBADF.
        if st.listening {
            for logical in &st.accept_waiters {
                self.pending_accept_ops.remove(logical);
                self.wake_with_x0(*logical, -(EBADF as i64));
            }
        }
        // Descarta conexões pendentes ainda não aceitas.
        for sid in st.pending {
            if let Some(est) = self.sockets.remove(&sid) {
                if est.tx_owned && est.tx_pipe != 0 {
                    self.pipe_close_end(est.tx_pipe, true);
                }
                if est.rx_owned && est.rx_pipe != 0 {
                    self.pipe_close_end(est.rx_pipe, false);
                }
            }
        }
        if st.tx_owned && st.tx_pipe != 0 {
            self.pipe_close_end(st.tx_pipe, true);
        }
        if st.rx_owned && st.rx_pipe != 0 {
            self.drop_ancillary_channel(st.rx_pipe);
            if st.logdr_client || st.netlink {
                if let Some(p) = self.pipes.get_mut(&st.rx_pipe) {
                    p.writers = 0;
                }
            }
            self.pipe_close_end(st.rx_pipe, false);
            if st.datagram && !st.tx_owned {
                // Canal rx próprio de dgram vinculado: some junto com o socket.
                self.pipes.remove(&st.rx_pipe);
            }
        }
    }

    fn socket_read(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        buf: u64,
        count: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (id, datagram, nonblock) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let Some(st) = self.sockets.get(&id) else {
            return err(EBADF);
        };
        let (rx, read_closed) = (st.rx_pipe, st.read_closed);
        if read_closed {
            return ok(0);
        }
        if rx == 0 {
            return err(ENOTCONN);
        }
        let d = self.pipe_read_pipe(thread_id, rx, nonblock, datagram, buf, count, memory);
        self.notify_pollers(memory);
        d
    }

    fn socket_write(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        data: Vec<u8>,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let d = self.socket_write_inner(thread_id, fd, data, context, memory);
        self.notify_pollers(memory);
        d
    }

    fn socket_write_inner(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        data: Vec<u8>,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (id, datagram, nonblock) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let Some(st) = self.sockets.get(&id) else {
            return err(EBADF);
        };
        if datagram && st.logd {
            let n = data.len() as u64;
            self.record_android_log(data, memory);
            return ok(n);
        }
        if st.logdr_client {
            let rx = st.rx_pipe;
            let n = data.len() as u64;
            self.serve_logdr(id, rx, &data);
            return ok(n);
        }
        if st.netlink {
            return self.netlink_send(fd, &data, memory);
        }
        if st.property_client {
            let n = data.len() as u64;
            self.handle_property_service_message(&data);
            return ok(n);
        }
        let (tx, write_closed) = (st.tx_pipe, st.write_closed);
        if write_closed {
            return err(EPIPE);
        }
        // Dgram AF_INET conectado: o destino é o peer; resolve o rx dele.
        let tx = if tx == 0 && datagram && st.inet {
            match st.inet_peer {
                Some((ip, port)) => match self.find_inet_target(ip, port) {
                    Some(tid) => self
                        .sockets
                        .get(&tid)
                        .map(|t| t.rx_pipe)
                        .filter(|&r| r != 0)
                        .unwrap_or(0),
                    None => 0,
                },
                None => 0,
            }
        } else {
            tx
        };
        if tx == 0 {
            return err(if datagram { EDESTADDRREQ } else { ENOTCONN });
        }
        if datagram {
            // Datagrama: frame atômico [len u32][payload] no canal tx.
            if data.len() + 4 > PIPE_CAP {
                return err(EMSGSIZE);
            }
            let is_inet = self.sockets.get(&id).map(|s| s.inet).unwrap_or(false);
            let sender = if is_inet {
                Some(self.inet_autobind(id))
            } else {
                None
            };
            let Some(p) = self.pipes.get_mut(&tx) else {
                return err(EPIPE);
            };
            if p.readers == 0 {
                return err(EPIPE);
            }
            let need = data.len() + 4;
            if need > PIPE_CAP.saturating_sub(p.buf.len()) {
                // Buffer cheio: EAGAIN (não bloqueia datagrama nesta versão).
                return err(EAGAIN);
            }
            for b in (data.len() as u32).to_le_bytes() {
                p.buf.push_back(b);
            }
            for &b in &data {
                p.buf.push_back(b);
            }
            if let Some(sender) = sender {
                self.udp_senders.entry(tx).or_default().push_back(sender);
            }
            self.pipe_serve_readers(tx, self.logical_tid(thread_id), memory);
            return ok(data.len() as u64);
        }
        self.pipe_write_pipe(thread_id, tx, nonblock, data, context, memory)
    }

    /// Entrega um datagrama UDP ao socket vinculado a `(ip, porta)`.
    fn inet_sendto_key(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        dest: (u32, u16),
        data: &[u8],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let sender = {
            let (id, _, _) = match self.socket_check(fd) {
                Ok(v) => v,
                Err(e) => return err(e),
            };
            self.inet_autobind(id)
        };
        if data.len() + 4 > PIPE_CAP {
            return err(EMSGSIZE);
        }
        let (ip, port) = dest;
        if ip != 0 && ip != 0x7F00_0001 {
            return err(EHOSTUNREACH);
        }
        let Some(tid) = self.find_inet_target(ip, port) else {
            return err(ECONNREFUSED);
        };
        let Some(tst) = self.sockets.get(&tid) else {
            return err(ECONNREFUSED);
        };
        if !tst.datagram || tst.rx_pipe == 0 {
            return err(ECONNREFUSED);
        }
        let rx = tst.rx_pipe;
        let Some(p) = self.pipes.get_mut(&rx) else {
            return err(ECONNREFUSED);
        };
        if p.readers == 0 {
            return err(ECONNREFUSED);
        }
        if data.len() + 4 > PIPE_CAP.saturating_sub(p.buf.len()) {
            return err(EAGAIN);
        }
        for b in (data.len() as u32).to_le_bytes() {
            p.buf.push_back(b);
        }
        for &b in data {
            p.buf.push_back(b);
        }
        self.udp_senders.entry(rx).or_default().push_back(sender);
        self.pipe_serve_readers(rx, self.logical_tid(thread_id), memory);
        self.notify_pollers(memory);
        ok(data.len() as u64)
    }

    /// Caminhos do `logd` virtual (socket de datagramas de log do Android).
    fn is_logd_path(key: &str) -> bool {
        key == "/dev/socket/logdw" || key == "/dev/socket/logd"
    }

    /// Monta um `struct log_msg` (cabeçalho logger_entry_v4 de 28 bytes +
    /// payload `[prio][tag\0][msg]`) para um log capturado.
    fn build_log_msg(log: &AndroidLog) -> Vec<u8> {
        // Payload `[prio][tag\0][msg\0]`; o último NUL é o terminador que
        // liblog/processLogBuffer espera em `len - 1` (sem ele a última letra
        // da mensagem é sobrescrita pelo NUL).
        let payload_len = 1 + log.tag.len() + 1 + log.message.len() + 1;
        let mut out = vec![0u8; 28 + payload_len];
        out[0..2].copy_from_slice(&(payload_len as u16).to_le_bytes());
        out[2..4].copy_from_slice(&28u16.to_le_bytes());
        out[4..8].copy_from_slice(&(log.pid as i32).to_le_bytes());
        out[8..12].copy_from_slice(&(log.pid as u32).to_le_bytes());
        out[12..16].copy_from_slice(&log.sec.to_le_bytes());
        out[16..20].copy_from_slice(&log.nsec.to_le_bytes());
        out[20..24].copy_from_slice(&(log.id as u32).to_le_bytes());
        out[24..28].copy_from_slice(&0u32.to_le_bytes());
        let mut o = 28;
        out[o] = log.priority;
        o += 1;
        out[o..o + log.tag.len()].copy_from_slice(log.tag.as_bytes());
        o += log.tag.len();
        out[o] = 0;
        o += 1;
        out[o..o + log.message.len()].copy_from_slice(log.message.as_bytes());
        out
    }

    /// Atende um comando do leitor `logdr` (dumpAndClose/stream lids=...
    /// [tail=...] [start=s.ns] [pid=...]): enfileira um frame `log_msg` por
    /// entrada no `rx_pipe` do cliente.
    fn serve_logdr(&mut self, sid: u64, rx: u64, cmd: &[u8]) {
        let text = String::from_utf8_lossy(cmd);
        let text = text.trim_end_matches('\0');
        let is_stream = text.split_whitespace().next() == Some("stream");
        let mut lids: Vec<u8> = Vec::new();
        let mut tail: usize = 0;
        let mut pid_filter: Option<u32> = None;
        let mut start: Option<(u32, u32)> = None;
        for tok in text.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("lids=") {
                for part in rest.split(',') {
                    if let Ok(v) = part.parse::<u8>() {
                        lids.push(v);
                    }
                }
            } else if let Some(rest) = tok.strip_prefix("tail=") {
                tail = rest.parse().unwrap_or(0);
            } else if let Some(rest) = tok.strip_prefix("pid=") {
                pid_filter = rest.parse().ok();
            } else if let Some(rest) = tok.strip_prefix("start=") {
                let mut it = rest.splitn(2, '.');
                let s = it.next().and_then(|v| v.parse().ok());
                let n = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
                if let Some(s) = s {
                    start = Some((s, n));
                }
            }
        }
        let mut selected: Vec<AndroidLog> = self
            .android_logs
            .iter()
            .filter(|log| {
                let id_ok = lids.is_empty() || lids.contains(&log.id);
                let pid_ok = match pid_filter {
                    Some(p) if p != 0 => log.pid as u32 == p,
                    _ => true,
                };
                let start_ok = match start {
                    Some((s, n)) => (log.sec, log.nsec) >= (s, n),
                    None => true,
                };
                id_ok && pid_ok && start_ok
            })
            .cloned()
            .collect();
        if tail > 0 && selected.len() > tail {
            selected.drain(..selected.len() - tail);
        }
        let mut total = 0usize;
        if let Some(p) = self.pipes.get_mut(&rx) {
            for log in &selected {
                let msg = Self::build_log_msg(log);
                if total + 4 + msg.len() > PIPE_CAP {
                    break;
                }
                p.buf.extend((msg.len() as u32).to_le_bytes());
                p.buf.extend(msg.iter().copied());
                total += 4 + msg.len();
            }
            if let Some(st) = self.sockets.get_mut(&sid) {
                st.logdr_stream = is_stream;
                st.logdr_lids = lids.clone();
                st.logdr_pid = pid_filter;
            }
            if !is_stream {
                p.writers = 0; // EOF após drenar os frames atuais
            }
        }
    }

    /// Registra um datagrama enviado ao `logd` virtual (cru + parseado e
    /// empurrado para clientes `stream` do logdr).
    fn record_android_log(&mut self, data: Vec<u8>, memory: &mut GuestMemory) {
        let parsed = parse_android_log(&data);
        if let Some(log) = &parsed {
            self.android_logs.push(log.clone());
        }
        self.android_log_raw.push(data);
        if let Some(log) = parsed {
            self.push_log_to_streams(&log, memory);
            self.notify_pollers(memory);
        }
    }

    /// Empurra um novo log para todos os clientes `logdr` em modo stream que
    /// casam com o filtro de lids/pid; acorda leitores bloqueados.
    fn push_log_to_streams(&mut self, log: &AndroidLog, memory: &mut GuestMemory) {
        let ids: Vec<u64> = self
            .sockets
            .iter()
            .filter(|(_, st)| {
                st.logdr_stream
                    && st.rx_pipe != 0
                    && (st.logdr_lids.is_empty() || st.logdr_lids.contains(&log.id))
                    && match st.logdr_pid {
                        Some(p) if p != 0 => log.pid as u32 == p,
                        _ => true,
                    }
            })
            .map(|(&id, _)| id)
            .collect();
        let mut wakes = Vec::new();
        for id in ids {
            let Some(rx) = self.sockets.get(&id).map(|s| s.rx_pipe) else {
                continue;
            };
            let msg = Self::build_log_msg(log);
            if let Some(p) = self.pipes.get_mut(&rx) {
                if p.readers == 0 || 4 + msg.len() > PIPE_CAP.saturating_sub(p.buf.len()) {
                    continue;
                }
                p.buf.extend((msg.len() as u32).to_le_bytes());
                p.buf.extend(msg.iter().copied());
                wakes.push(rx);
            }
        }
        for rx in wakes {
            self.pipe_serve_readers(rx, self.active_pid, memory);
        }
    }

    /// Entrega um datagrama ao socket dgram vinculado a `key`.
    fn dgram_send_key(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        key: &str,
        data: &[u8],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        if let Err(e) = self.socket_check(fd) {
            return err(e);
        }
        if data.len() + 4 > PIPE_CAP {
            return err(EMSGSIZE);
        }
        if Self::is_logd_path(key) {
            self.record_android_log(data.to_vec(), memory);
            return ok(data.len() as u64);
        }
        let Some(&tid) = self.unix_bindings.get(key) else {
            return err(ENOENT);
        };
        let Some(tst) = self.sockets.get(&tid) else {
            return err(ENOENT);
        };
        if !tst.datagram || tst.rx_pipe == 0 {
            return err(ECONNREFUSED);
        }
        let rx = tst.rx_pipe;
        let Some(p) = self.pipes.get_mut(&rx) else {
            return err(ECONNREFUSED);
        };
        if p.readers == 0 {
            return err(ECONNREFUSED);
        }
        let need = data.len() + 4;
        if need > PIPE_CAP.saturating_sub(p.buf.len()) {
            return err(EAGAIN);
        }
        for b in (data.len() as u32).to_le_bytes() {
            p.buf.push_back(b);
        }
        for &b in data {
            p.buf.push_back(b);
        }
        self.pipe_serve_readers(rx, self.logical_tid(thread_id), memory);
        self.notify_pollers(memory);
        ok(data.len() as u64)
    }

    fn sendto(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (fd, buf, len) = (a[0], a[1], a[2]);
        let (sid, datagram, _nonblock) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let len = len.min(MAX_IO_BYTES as u64) as usize;
        let mut data = vec![0u8; len];
        if len > 0 && read_guest(memory, buf, &mut data).is_err() {
            return err(EFAULT);
        }
        if self.sockets.get(&sid).is_some_and(|s| s.netlink) {
            return self.netlink_send(fd, &data, memory);
        }
        if datagram && a[4] != 0 {
            let is_inet = self
                .sockets
                .get(&self.socket_check(fd).map(|v| v.0).unwrap_or(0))
                .map(|s| s.inet)
                .unwrap_or(false);
            if is_inet {
                let dest = match Self::read_sockaddr_in(memory, a[4], a[5]) {
                    Ok(v) => v,
                    Err(e) => return err(e),
                };
                return self.inet_sendto_key(thread_id, fd, dest, &data, memory);
            }
            match Self::read_sockaddr_key(memory, a[4], a[5]) {
                Ok(Some(key)) => return self.dgram_send_key(thread_id, fd, &key, &data, memory),
                Ok(None) => {}
                Err(e) => return err(e),
            }
        }
        self.socket_write(thread_id, fd, data, context, memory)
    }

    fn recvfrom(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (fd, buf, len) = (a[0], a[1], a[2]);
        if let Err(e) = self.socket_check(fd) {
            return err(e);
        }
        let (sid, sdatagram, _) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        if self.sockets.get(&sid).is_some_and(|s| s.netlink) {
            let d = self.socket_read(thread_id, fd, buf, len, memory);
            if let SyscallDisposition::Complete { return_value } = &d {
                if (*return_value as i64) >= 0
                    && a[4] != 0
                    && a[5] != 0
                    && Self::write_sockaddr_nl(memory, a[4], a[5], 0, 0).is_err()
                {
                    return err(EFAULT);
                }
            }
            return d;
        }
        let inet_rx = if sdatagram {
            self.sockets
                .get(&sid)
                .and_then(|st| if st.inet { Some(st.rx_pipe) } else { None })
        } else {
            None
        };
        let sender =
            inet_rx.and_then(|rx| self.udp_senders.get(&rx).and_then(|q| q.front().copied()));
        let d = self.socket_read(thread_id, fd, buf, len, memory);
        if let (Some((ip, port)), SyscallDisposition::Complete { return_value }) = (sender, &d) {
            if (*return_value as i64) >= 0 && a[4] != 0 && a[5] != 0 {
                if let Some(rx) = inet_rx {
                    if let Some(q) = self.udp_senders.get_mut(&rx) {
                        q.pop_front();
                    }
                }
                if Self::write_sockaddr_in(memory, a[4], a[5], ip, port).is_err() {
                    return err(EFAULT);
                }
            }
        } else if a[4] != 0 && a[5] != 0 {
            let _ = write_guest(memory, a[5], &0u32.to_le_bytes());
        }
        d
    }

    fn shutdown(&mut self, fd: u64, how: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        let id = match self.socket_check(fd) {
            Ok((id, _, _)) => id,
            Err(e) => return err(e),
        };
        let Some(st) = self.sockets.get_mut(&id) else {
            return err(EBADF);
        };
        if st.datagram {
            return ok(0);
        }
        if st.rx_pipe == 0 {
            return err(ENOTCONN);
        }
        let rd = how == 0 || how == 2;
        let wr = how == 1 || how == 2;
        let (rx, tx) = (st.rx_pipe, st.tx_pipe);
        let mut close_rx = false;
        let mut close_tx = false;
        if rd && !st.read_closed {
            st.read_closed = true;
            close_rx = true;
        }
        if wr && !st.write_closed {
            st.write_closed = true;
            close_tx = true;
        }
        if close_tx {
            self.pipe_close_end(tx, true);
        }
        if close_rx {
            self.pipe_close_end(rx, false);
        }
        self.notify_pollers(memory);
        ok(0)
    }

    fn getsockopt(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (fd, level, optname, optval, optlen_ptr) = (a[0], a[1], a[2], a[3], a[4]);
        let (id, datagram, _) = match self.socket_check(fd) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        if level != 1 || optval == 0 || optlen_ptr == 0 {
            return ok(0);
        }
        let is_inet = self.sockets.get(&id).map(|st| st.inet).unwrap_or(false);
        let value: i32 = match optname {
            3 => {
                if datagram {
                    2
                } else {
                    1
                }
            }
            39 => {
                if is_inet {
                    2 // SO_DOMAIN = AF_INET
                } else {
                    1 // SO_DOMAIN = AF_UNIX
                }
            }
            _ => 0, // SO_ERROR, SO_ACCEPTCONN, SO_PROTOCOL, ...
        };
        let mut lb = [0u8; 4];
        if read_guest(memory, optlen_ptr, &mut lb).is_err() {
            return err(EFAULT);
        }
        let l = u32::from_le_bytes(lb);
        if l >= 4 && write_guest(memory, optval, &value.to_le_bytes()).is_err() {
            return err(EFAULT);
        }
        if write_guest(memory, optlen_ptr, &4u32.to_le_bytes()).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    /// `eventfd2(initval, flags)`: contador de 64 bits; `EFD_SEMAPHORE`,
    /// `EFD_NONBLOCK`. Devolve o fd (aberto O_RDWR).
    fn eventfd2(&mut self, a: [u64; 6], _memory: &mut GuestMemory) -> SyscallDisposition {
        let initval = a[0] as u32;
        let flags = a[1];
        if initval == u32::MAX {
            return err(EINVAL);
        }
        let id = self.next_eventfd_id;
        self.next_eventfd_id += 1;
        self.eventfds.insert(
            id,
            EventfdState {
                counter: initval as u64,
                semaphore: flags & EFD_SEMAPHORE != 0,
                waiters: Vec::new(),
                writers: Vec::new(),
            },
        );
        let fd = self.next_fd;
        self.next_fd += 1;
        let status = 2 | if flags & EFD_NONBLOCK != 0 {
            O_NONBLOCK
        } else {
            0
        };
        let mut of = OpenFile::eventfd(id, status);
        of.cloexec = flags & O_CLOEXEC != 0;
        self.files.insert(fd, of);
        ok(fd)
    }

    /// Atende leitores/escritores de um eventfd enquanto possível.
    fn eventfd_serve(&mut self, id: u64, memory: &mut GuestMemory) {
        for _ in 0..1024 {
            // Leitores primeiro: com contador > 0, o primeiro acorda.
            let first = self.eventfds.get(&id).and_then(|ef| {
                if ef.counter > 0 {
                    ef.waiters.first().copied()
                } else {
                    None
                }
            });
            if let Some(logical) = first {
                let Some(PendingEventfdOp::Read { buf }) =
                    self.pending_eventfd_ops.remove(&logical)
                else {
                    if let Some(ef) = self.eventfds.get_mut(&id) {
                        if !ef.waiters.is_empty() {
                            ef.waiters.remove(0);
                        }
                    }
                    continue;
                };
                let Some(ef) = self.eventfds.get_mut(&id) else {
                    return;
                };
                let value = if ef.semaphore { 1 } else { ef.counter };
                ef.counter -= value;
                ef.waiters.remove(0);
                let mut out = [0u8; 8];
                out.copy_from_slice(&value.to_le_bytes());
                let rv = if write_guest(memory, buf, &out).is_err() {
                    -(EFAULT as i64)
                } else {
                    8
                };
                self.wake_with_x0(logical, rv);
                continue;
            }
            // Escritores: aceita se couber sem estourar (máx u64::MAX - 1).
            let first_w = self.eventfds.get(&id).and_then(|ef| {
                ef.writers
                    .first()
                    .copied()
                    .and_then(|l| match self.pending_eventfd_ops.get(&l) {
                        Some(PendingEventfdOp::Write { value }) => Some((l, *value)),
                        _ => None,
                    })
            });
            if let Some((logical, value)) = first_w {
                let Some(ef) = self.eventfds.get_mut(&id) else {
                    return;
                };
                if ef.counter.checked_add(value).is_some() && ef.counter + value < u64::MAX {
                    ef.counter += value;
                    ef.writers.remove(0);
                    self.pending_eventfd_ops.remove(&logical);
                    self.wake_with_x0(logical, 8);
                    continue;
                }
            }
            break;
        }
    }

    fn eventfd_read(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        buf: u64,
        count: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let Some(of) = self.files.get(&fd) else {
            return err(EBADF);
        };
        let FileData::Eventfd { id } = of.data else {
            return err(EBADF);
        };
        if count < 8 {
            return err(EINVAL);
        }
        let nonblock = of.status_flags & O_NONBLOCK != 0;
        let logical = self.logical_tid(thread_id);
        let Some(ef) = self.eventfds.get_mut(&id) else {
            return err(EBADF);
        };
        if ef.counter == 0 {
            if nonblock {
                return err(EAGAIN);
            }
            self.pending_eventfd_ops
                .insert(logical, PendingEventfdOp::Read { buf });
            ef.waiters.push(logical);
            return SyscallDisposition::Block {
                token: PendingOpId::from_raw(logical),
            };
        }
        let value = if ef.semaphore { 1 } else { ef.counter };
        ef.counter -= value;
        let mut out = [0u8; 8];
        out.copy_from_slice(&value.to_le_bytes());
        if write_guest(memory, buf, &out).is_err() {
            return err(EFAULT);
        }
        self.eventfd_serve(id, memory);
        self.notify_pollers(memory);
        ok(8)
    }

    fn eventfd_write(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        data: &[u8],
        count: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let Some(of) = self.files.get(&fd) else {
            return err(EBADF);
        };
        let FileData::Eventfd { id } = of.data else {
            return err(EBADF);
        };
        if count < 8 || data.len() < 8 {
            return err(EINVAL);
        }
        let value = u64::from_le_bytes(data[0..8].try_into().unwrap());
        if value == u64::MAX {
            return err(EINVAL);
        }
        let nonblock = of.status_flags & O_NONBLOCK != 0;
        let logical = self.logical_tid(thread_id);
        let Some(ef) = self.eventfds.get_mut(&id) else {
            return err(EBADF);
        };
        if ef.counter.checked_add(value).is_some() && ef.counter + value < u64::MAX {
            ef.counter += value;
            self.eventfd_serve(id, memory);
            self.notify_pollers(memory);
            return ok(8);
        }
        if nonblock {
            return err(EAGAIN);
        }
        self.pending_eventfd_ops
            .insert(logical, PendingEventfdOp::Write { value });
        ef.writers.push(logical);
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// `memfd_create(name, flags)`: arquivo em memória anônimo com nome; selos
    /// opcionais via `MFD_ALLOW_SEALING`.
    fn memfd_create(&mut self, a: [u64; 6], memory: &GuestMemory) -> SyscallDisposition {
        let (name_ptr, flags) = (a[0], a[1]);
        if flags & !(MEMFD_CLOEXEC | MEMFD_ALLOW_SEALING) != 0 {
            return err(EINVAL);
        }
        let Some(name) = read_c_string(memory, name_ptr, 256) else {
            return err(EFAULT);
        };
        let state = Rc::new(RefCell::new(MemfdState::new(
            flags & MEMFD_ALLOW_SEALING != 0,
        )));
        let fd = self.next_fd;
        self.next_fd += 1;
        let mut of = OpenFile::memfd(state, &name);
        of.cloexec = flags & MEMFD_CLOEXEC != 0;
        self.files.insert(fd, of);
        ok(fd)
    }

    /// `pwrite64(fd, buf, count, offset)`: escrita posicionada sem mudar a
    /// posição corrente do descritor (memfd/host/mem).
    fn pwrite64(&mut self, a: [u64; 6], memory: &GuestMemory) -> SyscallDisposition {
        let (fd, buf, count, offset) = (a[0], a[1], a[2], a[3]);
        let len = count.min(MAX_IO_BYTES as u64) as usize;
        let mut data = vec![0u8; len];
        if len > 0 && read_guest(memory, buf, &mut data).is_err() {
            return err(EFAULT);
        }
        let Some(of) = self.files.get_mut(&fd) else {
            return err(EBADF);
        };
        match &mut of.data {
            FileData::Host(f) => {
                let cur = match f.stream_position() {
                    Ok(v) => v,
                    Err(_) => return err(ESPIPE),
                };
                if f.seek(SeekFrom::Start(offset)).is_err() {
                    return err(EINVAL);
                }
                let res = Write::write(f, &data);
                let _ = f.seek(SeekFrom::Start(cur));
                match res {
                    Ok(n) => ok(n as u64),
                    Err(e) => err(Self::io_errno(&e)),
                }
            }
            FileData::Mem { data: d, .. } => {
                let Ok(off) = usize::try_from(offset) else {
                    return err(EINVAL);
                };
                let Some(end) = off.checked_add(len) else {
                    return err(EINVAL);
                };
                if end > d.len() {
                    d.resize(end, 0);
                }
                d[off..end].copy_from_slice(&data);
                ok(len as u64)
            }
            FileData::Memfd { state } => {
                let mut st = state.borrow_mut();
                if st.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
                    return err(EPERM);
                }
                let Ok(off) = usize::try_from(offset) else {
                    return err(EINVAL);
                };
                let Some(end) = off.checked_add(len) else {
                    return err(EINVAL);
                };
                if end > st.len && st.seals & F_SEAL_GROW != 0 {
                    return err(EPERM);
                }
                st.write_at(off, &data);
                ok(len as u64)
            }
            FileData::Zero => ok(len as u64),
            _ => err(ESPIPE),
        }
    }

    /// `sendfile(out_fd, in_fd, offset, count)`: copia de arquivo/memfd/zero
    /// para arquivo/memfd/pipe/socket/console, respeitando offset opcional.
    /// `vmsplice(fd, iov, nr_segs, flags)`: transfere entre iovecs do guest
    /// e uma ponta de pipe (escrita: iovecs → pipe; leitura: pipe → iovecs).
    fn vmsplice(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (iov_ptr, nr_segs, flags) = (a[1], a[2], a[3]);
        if flags & !0x7 != 0 {
            return err(EINVAL);
        }
        let pipe = match self.files.get(&fd).map(|o| &o.data) {
            Some(FileData::Pipe { pipe_id, write }) => (*pipe_id, *write),
            _ => return err(EBADF),
        };
        let (pipe_id, write) = pipe;
        let segs = (nr_segs as usize).min(256);
        let mut iovecs: Vec<(u64, usize)> = Vec::with_capacity(segs);
        for i in 0..segs {
            let base = iov_ptr + (i as u64) * 16;
            let Some(ptr) = read_guest_u64(memory, base).ok() else {
                return err(EFAULT);
            };
            let Some(len) = read_guest_u64(memory, base + 8).ok() else {
                return err(EFAULT);
            };
            let len = len.min(MAX_IO_BYTES as u64) as usize;
            iovecs.push((ptr, len));
        }
        if write {
            let avail = self
                .pipes
                .get(&pipe_id)
                .map(|p| PIPE_CAP.saturating_sub(p.buf.len()))
                .unwrap_or(0);
            if avail == 0 {
                if flags & 2 != 0 {
                    return err(EAGAIN);
                }
                let mut captured = Vec::new();
                let mut budget = PIPE_CAP;
                for (ptr, len) in iovecs {
                    if budget == 0 {
                        break;
                    }
                    if len == 0 {
                        continue;
                    }
                    let take = len.min(budget);
                    let mut buf = vec![0u8; take];
                    if read_guest(memory, ptr, &mut buf).is_err() {
                        return err(EFAULT);
                    }
                    captured.extend_from_slice(&buf);
                    budget -= take;
                }
                let logical = self.logical_tid(thread_id);
                self.pending_vmsplices.insert(
                    logical,
                    PendingVmSplice::ToPipe {
                        pipe_id,
                        data: captured,
                    },
                );
                return SyscallDisposition::Block {
                    token: PendingOpId::from_raw(logical),
                };
            }
            let mut budget = avail;
            let mut total = 0usize;
            for (ptr, len) in iovecs {
                if budget == 0 || len == 0 {
                    continue;
                }
                let take = len.min(budget);
                let mut buf = vec![0u8; take];
                if read_guest(memory, ptr, &mut buf).is_err() {
                    if total == 0 {
                        return err(EFAULT);
                    }
                    break;
                }
                if let Some(p) = self.pipes.get_mut(&pipe_id) {
                    p.buf.extend(buf);
                }
                total += take;
                budget -= take;
            }
            if total > 0 {
                self.pipe_serve_readers(pipe_id, self.active_pid, memory);
                self.notify_pollers(memory);
            }
            ok(total as u64)
        } else {
            let (empty, eof) = match self.pipes.get(&pipe_id) {
                Some(p) => (p.buf.is_empty(), p.writers == 0),
                None => return err(EBADF),
            };
            if empty {
                if eof {
                    return ok(0);
                }
                if flags & 2 != 0 {
                    return err(EAGAIN);
                }
                let logical = self.logical_tid(thread_id);
                self.pending_vmsplices
                    .insert(logical, PendingVmSplice::FromPipe { pipe_id, iovecs });
                return SyscallDisposition::Block {
                    token: PendingOpId::from_raw(logical),
                };
            }
            let mut total = 0usize;
            for (ptr, len) in iovecs {
                if len == 0 {
                    continue;
                }
                let Some(p) = self.pipes.get_mut(&pipe_id) else {
                    return err(EBADF);
                };
                if p.buf.is_empty() {
                    break;
                }
                let take = len.min(p.buf.len());
                let mut buf = vec![0u8; take];
                for (i, slot) in buf.iter_mut().enumerate() {
                    *slot = p.buf[i];
                }
                p.buf.drain(..take);
                if write_guest(memory, ptr, &buf).is_err() {
                    return err(EFAULT);
                }
                total += take;
            }
            if total > 0 {
                self.pipe_serve_writers(pipe_id);
                self.notify_pollers(memory);
            }
            ok(total as u64)
        }
    }

    /// Reavalia `tee`/`vmsplice` bloqueados após mudanças em pipes.
    fn serve_pending_tee_vmsplice(&mut self, memory: &mut GuestMemory) {
        if !self.pending_tees.is_empty() {
            let logics: Vec<u64> = self.pending_tees.keys().copied().collect();
            for logical in logics {
                let Some(op) = self.pending_tees.get(&logical).cloned() else {
                    continue;
                };
                let pid = self.pid_of(logical);
                let outcome =
                    self.with_process(pid, |k| k.try_finish_pending_tee(logical, &op, memory));
                if let Some(rv) = outcome {
                    self.pending_tees.remove(&logical);
                    self.wake_with_x0(logical, rv);
                }
            }
        }
        if !self.pending_vmsplices.is_empty() {
            let caller_pid = self.active_pid;
            let logics: Vec<u64> = self.pending_vmsplices.keys().copied().collect();
            for logical in logics {
                let Some(op) = self.pending_vmsplices.get(&logical).cloned() else {
                    continue;
                };
                let pid = self.pid_of(logical);
                let outcome = self.with_process(pid, |k| {
                    k.try_finish_pending_vmsplice(logical, &op, caller_pid, memory)
                });
                if let Some(rv) = outcome {
                    self.pending_vmsplices.remove(&logical);
                    self.wake_with_x0(logical, rv);
                }
            }
        }
    }

    fn try_finish_pending_tee(
        &mut self,
        logical: u64,
        op: &PendingTee,
        memory: &mut GuestMemory,
    ) -> Option<i64> {
        let in_pipe = match self.files.get(&op.fd_in).map(|o| &o.data) {
            Some(FileData::Pipe {
                pipe_id,
                write: false,
            }) => *pipe_id,
            _ => return Some(-(EBADF as i64)),
        };
        let out_pipe = match self.files.get(&op.fd_out).map(|o| &o.data) {
            Some(FileData::Pipe {
                pipe_id,
                write: true,
            }) => *pipe_id,
            _ => return Some(-(EBADF as i64)),
        };
        let (empty, eof) = match self.pipes.get(&in_pipe) {
            Some(p) => (p.buf.is_empty(), p.writers == 0),
            None => return Some(-(EBADF as i64)),
        };
        if empty {
            if eof {
                return Some(0);
            }
            return None;
        }
        let avail = match self.pipes.get(&out_pipe) {
            Some(p) => PIPE_CAP.saturating_sub(p.buf.len()),
            None => return Some(-(EBADF as i64)),
        };
        if avail == 0 {
            return None;
        }
        let max = op.len.min(PIPE_CAP);
        let n = {
            let Some(src) = self.pipes.get(&in_pipe) else {
                return Some(-(EBADF as i64));
            };
            max.min(src.buf.len()).min(avail)
        };
        let bytes: Vec<u8> = match self.pipes.get(&in_pipe) {
            Some(src) => (0..n).map(|i| src.buf[i]).collect(),
            None => return Some(-(EBADF as i64)),
        };
        if let Some(dst) = self.pipes.get_mut(&out_pipe) {
            dst.buf.extend(bytes);
        } else {
            return Some(-(EBADF as i64));
        }
        self.pipe_serve_readers(out_pipe, logical, memory);
        Some(n as i64)
    }

    fn try_finish_pending_vmsplice(
        &mut self,
        logical: u64,
        op: &PendingVmSplice,
        caller_pid: u64,
        memory: &mut GuestMemory,
    ) -> Option<i64> {
        match op {
            PendingVmSplice::ToPipe { pipe_id, data } => {
                let Some(p) = self.pipes.get(pipe_id) else {
                    return Some(-(EBADF as i64));
                };
                let avail = PIPE_CAP.saturating_sub(p.buf.len());
                if avail == 0 {
                    return None;
                }
                if data.is_empty() {
                    return Some(0);
                }
                let take = avail.min(data.len());
                if let Some(p) = self.pipes.get_mut(pipe_id) {
                    p.buf.extend(data[..take].iter().copied());
                } else {
                    return Some(-(EBADF as i64));
                }
                self.pipe_serve_readers(*pipe_id, logical, memory);
                Some(take as i64)
            }
            PendingVmSplice::FromPipe { pipe_id, iovecs } => {
                let (empty, eof) = match self.pipes.get(pipe_id) {
                    Some(p) => (p.buf.is_empty(), p.writers == 0),
                    None => return Some(-(EBADF as i64)),
                };
                if empty {
                    if eof {
                        return Some(0);
                    }
                    return None;
                }
                let same_proc = self.pid_of(logical) == caller_pid;
                let mut total = 0usize;
                for &(ptr, len) in iovecs {
                    if len == 0 {
                        continue;
                    }
                    let Some(p) = self.pipes.get_mut(pipe_id) else {
                        return Some(-(EBADF as i64));
                    };
                    if p.buf.is_empty() {
                        break;
                    }
                    let take = len.min(p.buf.len());
                    let mut buf = vec![0u8; take];
                    for (i, slot) in buf.iter_mut().enumerate() {
                        *slot = p.buf[i];
                    }
                    p.buf.drain(..take);
                    if same_proc {
                        if write_guest(memory, ptr, &buf).is_err() {
                            return Some(-(EFAULT as i64));
                        }
                    } else {
                        self.queue_write(logical, ptr, &buf);
                    }
                    total += take;
                }
                if total > 0 {
                    self.pipe_serve_writers(*pipe_id);
                }
                Some(total as i64)
            }
        }
    }

    /// Registra um `splice` bloqueado (fonte pipe vazia ou destino pipe cheio)
    /// e devolve `Block` para o dispatcher pausar a thread.
    #[allow(clippy::too_many_arguments)]
    fn block_pending_splice(
        &mut self,
        thread_id: GuestThreadId,
        fd_in: u64,
        off_in_ptr: u64,
        fd_out: u64,
        off_out_ptr: u64,
        len: usize,
        explicit_in: Option<u64>,
        explicit_out: Option<u64>,
    ) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        self.pending_splices.insert(
            logical,
            PendingSplice {
                fd_in,
                fd_out,
                off_in_ptr,
                off_out_ptr,
                len,
                explicit_in,
                explicit_out,
            },
        );
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// Reavalia os `splice` bloqueados após qualquer mudança de pipe
    /// (dados novos, espaço livre, EOF/EPIPE). Conclui os prontos e acorda a
    /// thread com o retorno (bytes ou -errno).
    fn serve_pending_splices(&mut self, memory: &mut GuestMemory) {
        if self.pending_splices.is_empty() {
            return;
        }
        let logics: Vec<u64> = self.pending_splices.keys().copied().collect();
        for logical in logics {
            let Some(op) = self.pending_splices.get(&logical).cloned() else {
                continue;
            };
            let pid = self.pid_of(logical);
            let outcome =
                self.with_process(pid, |k| k.try_finish_pending_splice(logical, &op, memory));
            if let Some(rv) = outcome {
                self.pending_splices.remove(&logical);
                self.wake_with_x0(logical, rv);
            }
        }
    }

    fn try_finish_pending_splice(
        &mut self,
        logical: u64,
        op: &PendingSplice,
        memory: &mut GuestMemory,
    ) -> Option<i64> {
        if (op.fd_in > 2 && !self.files.contains_key(&op.fd_in))
            || (op.fd_out > 2 && !self.files.contains_key(&op.fd_out))
        {
            return Some(-(EBADF as i64));
        }
        let out_pipe = match self.files.get(&op.fd_out).map(|o| &o.data) {
            Some(FileData::Pipe { pipe_id, write }) => {
                if !*write {
                    return Some(-(EBADF as i64));
                }
                Some(*pipe_id)
            }
            Some(FileData::Console { .. })
            | Some(FileData::Host(_))
            | Some(FileData::Mem { .. })
            | Some(FileData::Memfd { .. })
            | Some(FileData::Zero) => None,
            Some(FileData::Socket { .. }) => return Some(-(EAGAIN as i64)),
            None if op.fd_out <= 2 => None,
            _ => return Some(-(EINVAL as i64)),
        };
        let mut max = op.len;
        if let Some(pid) = out_pipe {
            let Some(p) = self.pipes.get(&pid) else {
                return Some(-(EBADF as i64));
            };
            let avail = PIPE_CAP.saturating_sub(p.buf.len());
            if avail == 0 {
                return None;
            }
            max = max.min(avail);
        }
        let source_pipe = match self.files.get(&op.fd_in).map(|o| &o.data) {
            Some(FileData::Pipe { pipe_id, write }) => {
                if *write {
                    return Some(-(EBADF as i64));
                }
                Some(*pipe_id)
            }
            Some(FileData::Host(_))
            | Some(FileData::Mem { .. })
            | Some(FileData::Memfd { .. })
            | Some(FileData::Zero) => None,
            _ => return Some(-(EINVAL as i64)),
        };
        let mut data = vec![0u8; max];
        let n = match source_pipe {
            Some(pipe_id) => {
                let (empty, eof) = match self.pipes.get(&pipe_id) {
                    Some(p) => (p.buf.is_empty(), p.writers == 0),
                    None => return Some(-(EBADF as i64)),
                };
                if empty {
                    if eof {
                        return Some(0);
                    }
                    return None;
                }
                let Some(p) = self.pipes.get_mut(&pipe_id) else {
                    return Some(-(EBADF as i64));
                };
                let n = max.min(p.buf.len());
                for (i, slot) in data.iter_mut().take(n).enumerate() {
                    *slot = p.buf[i];
                }
                p.buf.drain(..n);
                self.pipe_serve_writers(pipe_id);
                n
            }
            None => {
                let Some(of) = self.files.get_mut(&op.fd_in) else {
                    return Some(-(EBADF as i64));
                };
                match of.read_for_sendfile(op.explicit_in, &mut data) {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
                        return Some(-(EINVAL as i64))
                    }
                    Err(e) => return Some(-(Self::io_errno(&e) as i64)),
                }
            }
        };
        if let Some(off) = op.explicit_in {
            if source_pipe.is_none() {
                let new_off = off.saturating_add(n as u64);
                self.queue_write(logical, op.off_in_ptr, &new_off.to_le_bytes());
            }
        }
        if n == 0 {
            return Some(0);
        }
        data.truncate(n);
        let written = if let Some(pid) = out_pipe {
            let Some(p) = self.pipes.get_mut(&pid) else {
                return Some(-(EBADF as i64));
            };
            p.buf.extend(data.iter().copied());
            self.pipe_serve_readers(pid, logical, memory);
            n as u64
        } else {
            match self.files.get(&op.fd_out).map(|o| &o.data) {
                Some(FileData::Console { fd }) => {
                    let fd = *fd;
                    if fd == 2 {
                        self.stderr.extend_from_slice(&data);
                    } else if fd == 1 {
                        self.stdout.extend_from_slice(&data);
                    }
                    data.len() as u64
                }
                None if op.fd_out <= 2 => {
                    if op.fd_out == 2 {
                        self.stderr.extend_from_slice(&data);
                    } else {
                        self.stdout.extend_from_slice(&data);
                    }
                    data.len() as u64
                }
                Some(FileData::Host(_))
                | Some(FileData::Mem { .. })
                | Some(FileData::Memfd { .. })
                | Some(FileData::Zero) => {
                    let Some(of) = self.files.get_mut(&op.fd_out) else {
                        return Some(-(EBADF as i64));
                    };
                    if let Some(off) = op.explicit_out {
                        let cur = match of.position() {
                            Ok(v) => v,
                            Err(_) => return Some(-(ESPIPE as i64)),
                        };
                        if of.seek_to(off).is_err() {
                            return Some(-(EINVAL as i64));
                        }
                        let r = of.write_data(&data);
                        let _ = of.seek_to(cur);
                        match r {
                            Ok(n) => n as u64,
                            Err(e) => return Some(-(Self::io_errno(&e) as i64)),
                        }
                    } else {
                        match of.write_data(&data) {
                            Ok(n) => n as u64,
                            Err(e) => return Some(-(Self::io_errno(&e) as i64)),
                        }
                    }
                }
                _ => return Some(-(EINVAL as i64)),
            }
        };
        if let Some(off) = op.explicit_out {
            if out_pipe.is_none() && op.fd_out > 2 {
                let new_off = off.saturating_add(written);
                self.queue_write(logical, op.off_out_ptr, &new_off.to_le_bytes());
            }
        }
        Some(written as i64)
    }

    /// `splice(fd_in, off_in, fd_out, off_out, len, flags)`: move bytes
    /// entre pipe/arquivo/memfd/console/socket (flags SPLICE_F_MOVE/NONBLOCK/
    /// MORE; `tee` duplica de pipe para pipe sem consumir). Suporta offsets
    /// explícitos em arquivos/memfd, EOF/EAGAIN em pipes e bloqueio quando a
    /// fonte é um pipe vazio ou o destino é um pipe cheio.
    fn splice(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (fd_in, off_in, fd_out, off_out, len, flags) = (a[0], a[1], a[2], a[3], a[4], a[5]);
        if flags & !0x7 != 0 {
            return err(EINVAL);
        }
        if fd_in == fd_out {
            return err(EINVAL);
        }
        if (fd_in > 2 && !self.files.contains_key(&fd_in))
            || (fd_out > 2 && !self.files.contains_key(&fd_out))
        {
            return err(EBADF);
        }
        let requested = len.min(MAX_IO_BYTES as u64) as usize;
        let mut max = requested;
        if max == 0 {
            return ok(0);
        }
        let explicit_in = if off_in != 0 {
            match read_guest_u64(memory, off_in) {
                Ok(v) => Some(v),
                Err(_) => return err(EFAULT),
            }
        } else {
            None
        };
        let explicit_out = if off_out != 0 {
            match read_guest_u64(memory, off_out) {
                Ok(v) => Some(v),
                Err(_) => return err(EFAULT),
            }
        } else {
            None
        };
        // Limita pela capacidade do pipe de destino (bloqueia se cheio).
        let out_pipe = match self.files.get(&fd_out).map(|o| &o.data) {
            Some(FileData::Pipe { pipe_id, write }) => Some((*pipe_id, *write)),
            Some(FileData::Console { .. })
            | Some(FileData::Host(_))
            | Some(FileData::Mem { .. })
            | Some(FileData::Memfd { .. })
            | Some(FileData::Zero)
            | Some(FileData::Socket { .. }) => None,
            None if fd_out <= 2 => None,
            _ => return err(EINVAL),
        };
        let dest_is_socket = matches!(
            self.files.get(&fd_out).map(|o| &o.data),
            Some(FileData::Socket { .. })
        );
        if let Some((pid, write)) = out_pipe {
            if !write {
                return err(EBADF);
            }
            let Some(p) = self.pipes.get(&pid) else {
                return err(EBADF);
            };
            let avail = PIPE_CAP.saturating_sub(p.buf.len());
            if avail == 0 {
                if flags & 2 != 0 || dest_is_socket {
                    return err(EAGAIN);
                }
                return self.block_pending_splice(
                    thread_id,
                    fd_in,
                    off_in,
                    fd_out,
                    off_out,
                    requested,
                    explicit_in,
                    explicit_out,
                );
            }
            max = max.min(avail);
        }
        // Lê a origem.
        let mut data = vec![0u8; max];
        let source_pipe = match self.files.get(&fd_in).map(|o| &o.data) {
            Some(FileData::Pipe { pipe_id, write }) => {
                if *write {
                    return err(EBADF);
                }
                Some(Some(*pipe_id))
            }
            Some(FileData::Host(_))
            | Some(FileData::Mem { .. })
            | Some(FileData::Memfd { .. })
            | Some(FileData::Zero) => Some(None),
            _ => None,
        };
        let n = match source_pipe {
            Some(Some(pipe_id)) => {
                let (empty, eof) = match self.pipes.get(&pipe_id) {
                    Some(p) => (p.buf.is_empty(), p.writers == 0),
                    None => return err(EBADF),
                };
                if empty {
                    if eof {
                        return ok(0);
                    }
                    if flags & 2 != 0 || dest_is_socket {
                        return err(EAGAIN);
                    }
                    return self.block_pending_splice(
                        thread_id,
                        fd_in,
                        off_in,
                        fd_out,
                        off_out,
                        requested,
                        explicit_in,
                        explicit_out,
                    );
                }
                let Some(p) = self.pipes.get_mut(&pipe_id) else {
                    return err(EBADF);
                };
                let n = max.min(p.buf.len());
                for i in 0..n {
                    data[i] = p.buf[i];
                }
                p.buf.drain(..n);
                self.pipe_serve_writers(pipe_id);
                n
            }
            Some(None) => {
                let Some(of) = self.files.get_mut(&fd_in) else {
                    return err(EBADF);
                };
                match of.read_for_sendfile(explicit_in, &mut data) {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => return err(EINVAL),
                    Err(e) => return err(Self::io_errno(&e)),
                }
            }
            None => return err(EINVAL),
        };
        if let Some(off) = explicit_in {
            if source_pipe == Some(None) {
                let new_off = off.saturating_add(n as u64);
                if write_guest(memory, off_in, &new_off.to_le_bytes()).is_err() {
                    return err(EFAULT);
                }
            }
        }
        if n == 0 {
            return ok(0);
        }
        data.truncate(n);
        // Escreve no destino.
        let written = if let Some((pipe_id, _)) = out_pipe {
            let Some(p) = self.pipes.get_mut(&pipe_id) else {
                return err(EBADF);
            };
            p.buf.extend(data.iter().copied());
            let r = data.len() as u64;
            self.pipe_serve_readers(pipe_id, self.active_pid, memory);
            self.notify_pollers(memory);
            r
        } else {
            match self.files.get(&fd_out).map(|o| &o.data) {
                Some(FileData::Socket { .. }) => {
                    match self.socket_write(thread_id, fd_out, data, context, memory) {
                        SyscallDisposition::Complete { return_value } => return_value,
                        other => return other,
                    }
                }
                Some(FileData::Console { fd }) => {
                    if *fd == 2 {
                        self.stderr.extend_from_slice(&data);
                    } else if *fd == 1 {
                        self.stdout.extend_from_slice(&data);
                    }
                    data.len() as u64
                }
                None if fd_out <= 2 => {
                    if fd_out == 2 {
                        self.stderr.extend_from_slice(&data);
                    } else {
                        self.stdout.extend_from_slice(&data);
                    }
                    data.len() as u64
                }
                Some(FileData::Host(_))
                | Some(FileData::Mem { .. })
                | Some(FileData::Memfd { .. })
                | Some(FileData::Zero) => {
                    let Some(of) = self.files.get_mut(&fd_out) else {
                        return err(EBADF);
                    };
                    if let Some(off) = explicit_out {
                        let cur = match of.position() {
                            Ok(v) => v,
                            Err(_) => return err(ESPIPE),
                        };
                        if of.seek_to(off).is_err() {
                            return err(EINVAL);
                        }
                        let r = of.write_data(&data);
                        let _ = of.seek_to(cur);
                        match r {
                            Ok(n) => n as u64,
                            Err(e) => return err(Self::io_errno(&e)),
                        }
                    } else {
                        match of.write_data(&data) {
                            Ok(n) => n as u64,
                            Err(e) => return err(Self::io_errno(&e)),
                        }
                    }
                }
                _ => return err(EINVAL),
            }
        };
        if let Some(off) = explicit_out {
            if out_pipe.is_none() && fd_out > 2 {
                let new_off = off.saturating_add(written);
                if write_guest(memory, off_out, &new_off.to_le_bytes()).is_err() {
                    return err(EFAULT);
                }
            }
        }
        ok(written)
    }

    /// `tee(fd_in, fd_out, len, flags)`: duplica bytes de um pipe (leitura)
    /// para outro (escrita) sem consumir a origem.
    fn tee(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (fd_in, fd_out, len, flags) = (a[0], a[1], a[2], a[3]);
        if flags & !0x7 != 0 || fd_in == fd_out {
            return err(EINVAL);
        }
        let in_pipe = match self.files.get(&fd_in).map(|o| &o.data) {
            Some(FileData::Pipe {
                pipe_id,
                write: false,
            }) => *pipe_id,
            Some(FileData::Pipe { .. }) => return err(EINVAL),
            _ => return err(EBADF),
        };
        let out_pipe = match self.files.get(&fd_out).map(|o| &o.data) {
            Some(FileData::Pipe {
                pipe_id,
                write: true,
            }) => *pipe_id,
            Some(FileData::Pipe { .. }) => return err(EINVAL),
            _ => return err(EBADF),
        };
        let max = (len.min(MAX_IO_BYTES as u64) as usize).min(PIPE_CAP);
        let (empty, eof) = match self.pipes.get(&in_pipe) {
            Some(src) => (src.buf.is_empty(), src.writers == 0),
            None => return err(EBADF),
        };
        if empty {
            if eof {
                return ok(0);
            }
            if flags & 2 != 0 {
                return err(EAGAIN);
            }
            let logical = self.logical_tid(thread_id);
            self.pending_tees.insert(
                logical,
                PendingTee {
                    fd_in,
                    fd_out,
                    len: max,
                },
            );
            return SyscallDisposition::Block {
                token: PendingOpId::from_raw(logical),
            };
        }
        let avail = match self.pipes.get(&out_pipe) {
            Some(dst) => PIPE_CAP.saturating_sub(dst.buf.len()),
            None => return err(EBADF),
        };
        if avail == 0 {
            if flags & 2 != 0 {
                return err(EAGAIN);
            }
            let logical = self.logical_tid(thread_id);
            self.pending_tees.insert(
                logical,
                PendingTee {
                    fd_in,
                    fd_out,
                    len: max,
                },
            );
            return SyscallDisposition::Block {
                token: PendingOpId::from_raw(logical),
            };
        }
        let n = match self.pipes.get(&in_pipe) {
            Some(src) => max.min(src.buf.len()).min(avail),
            None => return err(EBADF),
        };
        let bytes: Vec<u8> = match self.pipes.get(&in_pipe) {
            Some(src) => (0..n).map(|i| src.buf[i]).collect(),
            None => return err(EBADF),
        };
        if let Some(dst) = self.pipes.get_mut(&out_pipe) {
            dst.buf.extend(bytes);
        }
        self.pipe_serve_readers(out_pipe, self.active_pid, memory);
        self.notify_pollers(memory);
        ok(n as u64)
    }

    fn sendfile(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (out_fd, in_fd, offset_ptr, count) = (a[0], a[1], a[2], a[3]);
        let in_open = in_fd <= 2 || self.files.contains_key(&in_fd);
        let out_open = out_fd <= 2 || self.files.contains_key(&out_fd);
        if !in_open || !out_open {
            return err(EBADF);
        }
        if in_fd == out_fd {
            return err(EINVAL);
        }
        let max = count.min(MAX_IO_BYTES as u64) as usize;
        if max == 0 {
            return ok(0);
        }
        let explicit_off = if offset_ptr != 0 {
            match read_guest_u64(memory, offset_ptr) {
                Ok(v) => Some(v),
                Err(_) => return err(EFAULT),
            }
        } else {
            None
        };
        let mut data = vec![0u8; max];
        let Some(of) = self.files.get_mut(&in_fd) else {
            return err(EINVAL);
        };
        let n = match of.read_for_sendfile(explicit_off, &mut data) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => return err(EINVAL),
            Err(e) => return err(Self::io_errno(&e)),
        };
        if let Some(off) = explicit_off {
            let new_off = off.saturating_add(n as u64);
            if write_guest(memory, offset_ptr, &new_off.to_le_bytes()).is_err() {
                return err(EFAULT);
            }
        }
        if n == 0 {
            return ok(0);
        }
        data.truncate(n);
        enum OutTarget {
            Pipe(u64, bool),
            Socket,
            Console(u64),
            FileLike,
        }
        let target = match self.files.get(&out_fd).map(|o| &o.data) {
            Some(FileData::Pipe { pipe_id, write }) => OutTarget::Pipe(*pipe_id, *write),
            Some(FileData::Socket { .. }) => OutTarget::Socket,
            Some(FileData::Console { fd }) => OutTarget::Console(*fd as u64),
            Some(FileData::Host(_))
            | Some(FileData::Mem { .. })
            | Some(FileData::Memfd { .. })
            | Some(FileData::Zero) => OutTarget::FileLike,
            None if out_fd <= 2 => OutTarget::Console(if out_fd == 2 { 2 } else { 1 }),
            _ => return err(EINVAL),
        };
        match target {
            OutTarget::Pipe(pipe_id, write) => {
                if !write {
                    return err(EBADF);
                }
                let nonblock = self
                    .files
                    .get(&out_fd)
                    .is_some_and(|o| o.status_flags & O_NONBLOCK != 0);
                self.pipe_write_pipe(thread_id, pipe_id, nonblock, data, context, memory)
            }
            OutTarget::Socket => self.socket_write(thread_id, out_fd, data, context, memory),
            OutTarget::Console(cfd) => {
                if cfd == 2 {
                    self.stderr.extend_from_slice(&data);
                } else {
                    self.stdout.extend_from_slice(&data);
                }
                ok(data.len() as u64)
            }
            OutTarget::FileLike => {
                let Some(of) = self.files.get_mut(&out_fd) else {
                    return err(EBADF);
                };
                match of.write_data(&data) {
                    Ok(n) => ok(n as u64),
                    Err(e) => err(Self::io_errno(&e)),
                }
            }
        }
    }

    /// `fallocate(fd, mode, offset, len)`: 0/1 (alocar/estender, KEEP_SIZE),
    /// 2/3 (PUNCH_HOLE|KEEP_SIZE, zera o range em memória) e 4/5 (ZERO_RANGE).
    fn fallocate(&mut self, a: [u64; 6]) -> SyscallDisposition {
        let (fd, mode, offset, len) = (a[0], a[1], a[2], a[3]);
        if mode & !7 != 0 || (mode & 2 != 0 && mode & 1 == 0) || (mode & 2 != 0 && mode & 4 != 0) {
            return err(EINVAL);
        }
        let Some(of) = self.files.get_mut(&fd) else {
            return err(EBADF);
        };
        match of.allocate(offset, len, mode) {
            Ok(()) => ok(0),
            Err(e) => err(Self::io_errno(&e)),
        }
    }

    /// `sync_file_range(fd, offset, nbytes, flags)`: no-op validado.
    fn sync_file_range(&self, a: [u64; 6]) -> SyscallDisposition {
        let fd = a[0];
        if fd > 2 && !self.files.contains_key(&fd) {
            return err(EBADF);
        }
        if a[3] & !7 != 0 {
            return err(EINVAL);
        }
        ok(0)
    }

    fn getcpu(&self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        if a[0] != 0 && write_guest(memory, a[0], &0u32.to_le_bytes()).is_err() {
            return err(EFAULT);
        }
        if a[1] != 0 && write_guest(memory, a[1], &0u32.to_le_bytes()).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    /// `rseq(rseq, rseq_len, flags, sig)`: no-op (sem registro real).
    fn rseq(&self, a: [u64; 6]) -> SyscallDisposition {
        if a[1] != 32 || a[2] != 0 {
            return err(EINVAL);
        }
        ok(0)
    }

    /// `membarrier(cmd, flags)`: QUERY devolve os comandos privados suportados;
    /// register/barrier são no-op (execução em uma CPU lógica).
    fn membarrier(&self, a: [u64; 6]) -> SyscallDisposition {
        if a[1] != 0 {
            return err(EINVAL);
        }
        match a[0] {
            0 => ok(0x18), // PRIVATE_EXPEDITED | PRIVATE_EXPEDITED_SYNC_CORE
            8 | 16 | 64 | 128 => ok(0),
            _ => err(EINVAL),
        }
    }

    /// `ioctl` básico: TIOCGWINSZ/TIOCSWINSZ, TCGETS no console, FIONREAD,
    /// TIOCGPGRP.
    fn ioctl(&self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (fd, req, arg) = (a[0], a[1] & 0xFFFF_FFFF, a[2]);
        if fd > 2 && !self.files.contains_key(&fd) {
            return err(EBADF);
        }
        match req {
            0x5413 => {
                // TIOCGWINSZ: struct winsize (24x80).
                if arg == 0 {
                    return err(EFAULT);
                }
                let mut buf = [0u8; 8];
                buf[0..2].copy_from_slice(&24u16.to_le_bytes());
                buf[2..4].copy_from_slice(&80u16.to_le_bytes());
                if write_guest(memory, arg, &buf).is_err() {
                    return err(EFAULT);
                }
                ok(0)
            }
            0x5414 => {
                if arg == 0 {
                    return err(EFAULT);
                }
                let mut buf = [0u8; 8];
                if read_guest(memory, arg, &mut buf).is_err() {
                    return err(EFAULT);
                }
                ok(0)
            }
            0x541B => {
                // FIONREAD: bytes disponíveis para leitura.
                if arg == 0 {
                    return err(EFAULT);
                }
                let n: u32 = match self.files.get(&fd).map(|o| &o.data) {
                    Some(FileData::Pipe { pipe_id, .. }) => self
                        .pipes
                        .get(pipe_id)
                        .map(|p| p.buf.len().min(u32::MAX as usize) as u32)
                        .unwrap_or(0),
                    Some(FileData::Mem { data, pos }) => {
                        data.len().saturating_sub(*pos as usize) as u32
                    }
                    Some(FileData::Memfd { state }) => {
                        let st = state.borrow();
                        st.len.saturating_sub(st.pos as usize) as u32
                    }
                    _ => 0,
                };
                if write_guest(memory, arg, &n.to_le_bytes()).is_err() {
                    return err(EFAULT);
                }
                ok(0)
            }
            0x540F => {
                // TIOCGPGRP: pgid do processo ativo.
                if arg == 0 {
                    return err(EFAULT);
                }
                let pg = self.pgid_of(self.active_pid) as u32;
                if write_guest(memory, arg, &pg.to_le_bytes()).is_err() {
                    return err(EFAULT);
                }
                ok(0)
            }
            0x5401 if fd <= 2 => {
                // TCGETS no console virtual: termios zerado (isatty).
                if arg != 0 && write_guest(memory, arg, &[0u8; 36]).is_err() {
                    return err(EFAULT);
                }
                ok(0)
            }
            _ => err(ENOTTY),
        }
    }

    /// `signalfd4(fd, mask, sizemask, flags)`: cria (fd == -1) ou atualiza um
    /// signalfd. O fd lê `signalfd_siginfo` (128 B) dos sinais pendentes que
    /// casam com a máscara (normalmente bloqueados via `rt_sigprocmask`).
    fn signalfd4(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (fd, mask_ptr, sigsetsize, flags) = (a[0], a[1], a[2], a[3]);
        if sigsetsize != 8 {
            return err(EINVAL);
        }
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return err(EINVAL);
        }
        if mask_ptr == 0 {
            return err(EFAULT);
        }
        let mut sb = [0u8; 8];
        if read_guest(memory, mask_ptr, &mut sb).is_err() {
            return err(EFAULT);
        }
        let mask = u64::from_le_bytes(sb) & !((1u64 << 8) | (1u64 << 18));
        if fd & 0xFFFF_FFFF == 0xFFFF_FFFF {
            let id = self.next_signalfd_id;
            self.next_signalfd_id += 1;
            self.signalfds.insert(
                id,
                SignalfdState {
                    mask,
                    waiters: Vec::new(),
                    refs: 1,
                },
            );
            let nfd = self.next_fd;
            self.next_fd += 1;
            let status = 2 | if flags & O_NONBLOCK != 0 {
                O_NONBLOCK
            } else {
                0
            };
            let mut of = OpenFile::signalfd(id, status);
            of.cloexec = flags & O_CLOEXEC != 0;
            self.files.insert(nfd, of);
            return ok(nfd);
        }
        let Some(of) = self.files.get(&fd) else {
            return err(EBADF);
        };
        let FileData::Signalfd { id } = of.data else {
            return err(EINVAL);
        };
        if let Some(s) = self.signalfds.get_mut(&id) {
            s.mask = mask;
        }
        ok(fd)
    }

    /// Consome (remove) o `siginfo_t` pendente do sinal `sig` da thread e
    /// devolve os 128 bytes no layout de `signalfd_siginfo` (prefixo igual ao
    /// `siginfo_t` do Linux).
    fn signalfd_pending_info(&mut self, logical: u64, sig: u64) -> Vec<u8> {
        if let Some(q) = self.take_queued_siginfo(logical, sig) {
            let mut out = q;
            out.resize(128, 0);
            return out;
        }
        let (code, errno_, pid) = self.sig_pending_info.remove(&(logical, sig)).unwrap_or((
            0,
            0,
            self.pid_of(logical) as u32,
        ));
        let mut b = vec![0u8; 128];
        b[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
        b[4..8].copy_from_slice(&errno_.to_le_bytes());
        b[8..12].copy_from_slice(&code.to_le_bytes());
        b[16..20].copy_from_slice(&pid.to_le_bytes());
        b
    }

    fn signalfd_read(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        buf: u64,
        count: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (id, nonblock, mask) = {
            let Some(of) = self.files.get(&fd) else {
                return err(EBADF);
            };
            let FileData::Signalfd { id } = of.data else {
                return err(EBADF);
            };
            let mask = self.signalfds.get(&id).map(|s| s.mask).unwrap_or(0);
            (id, of.status_flags & O_NONBLOCK != 0, mask)
        };
        if count < 128 {
            return err(EINVAL);
        }
        let logical = self.logical_tid(thread_id);
        let pend = self.sig_pending.get(&logical).copied().unwrap_or(0) & mask;
        if pend == 0 {
            if nonblock {
                return err(EAGAIN);
            }
            if let Some(s) = self.signalfds.get_mut(&id) {
                if let Some(w) = s.waiters.iter_mut().find(|w| w.logical == logical) {
                    w.buf = buf;
                } else {
                    s.waiters.push(SignalfdWaiter { logical, buf });
                }
            }
            return SyscallDisposition::Block {
                token: PendingOpId::from_raw(logical),
            };
        }
        let sig = pend.trailing_zeros() as u64 + 1;
        if let Some(p) = self.sig_pending.get_mut(&logical) {
            *p &= !(1u64 << (sig - 1));
        }
        let info = self.signalfd_pending_info(logical, sig);
        if write_guest(memory, buf, &info).is_err() {
            return err(EFAULT);
        }
        ok(128)
    }

    /// Serve um leitor bloqueado de signalfd da thread `logical` se houver
    /// sinal pendente na máscara; devolve o retorno (`128`) ou `None`.
    fn serve_signalfd_waiter(&mut self, logical: u64) -> Option<i64> {
        let ids: Vec<u64> = self.signalfds.keys().copied().collect();
        for id in ids {
            let (mask, idx) = {
                let Some(s) = self.signalfds.get(&id) else {
                    continue;
                };
                let Some(idx) = s.waiters.iter().position(|w| w.logical == logical) else {
                    continue;
                };
                (s.mask, idx)
            };
            let pend = self.sig_pending.get(&logical).copied().unwrap_or(0) & mask;
            if pend == 0 {
                continue;
            }
            let sig = pend.trailing_zeros() as u64 + 1;
            if let Some(p) = self.sig_pending.get_mut(&logical) {
                *p &= !(1u64 << (sig - 1));
            }
            let info = self.signalfd_pending_info(logical, sig);
            let Some(w) = self
                .signalfds
                .get_mut(&id)
                .and_then(|s| (idx < s.waiters.len()).then(|| s.waiters.remove(idx)))
            else {
                continue;
            };
            self.queue_write(w.logical, w.buf, &info);
            return Some(128);
        }
        None
    }

    /// `timerfd_create(clockid, flags)`: timer anônimo por fd.
    fn timerfd_create(&mut self, a: [u64; 6]) -> SyscallDisposition {
        let (clockid, flags) = (a[0], a[1]);
        if !matches!(clockid, 0 | 1 | 5 | 6 | 7) {
            return err(EINVAL);
        }
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return err(EINVAL);
        }
        let id = self.next_timerfd_id;
        self.next_timerfd_id += 1;
        self.timerfds.insert(
            id,
            TimerfdState {
                clockid,
                refs: 1,
                ..Default::default()
            },
        );
        let fd = self.next_fd;
        self.next_fd += 1;
        let status = 2 | if flags & O_NONBLOCK != 0 {
            O_NONBLOCK
        } else {
            0
        };
        let mut of = OpenFile::timerfd(id, status);
        of.cloexec = flags & O_CLOEXEC != 0;
        self.files.insert(fd, of);
        ok(fd)
    }

    fn nanos_to_timespec_bytes(ns: u64) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
        out[8..16].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
        out
    }

    /// Expira um timerfd em `now`: acumula ticks e avança `next_expiry`
    /// (ou desarma se não há intervalo). Devolve `true` se expirou.
    fn timerfd_update(&mut self, id: u64, now: u64) -> bool {
        let Some(t) = self.timerfds.get_mut(&id) else {
            return false;
        };
        let Some(exp) = t.next_expiry else {
            return false;
        };
        if exp > now {
            return false;
        }
        let inc = (now - exp)
            .checked_div(t.interval_ns)
            .map_or(1, |extra| 1u64.saturating_add(extra));
        t.ticks = t.ticks.saturating_add(inc);
        if t.interval_ns > 0 {
            t.next_expiry = Some(exp.saturating_add(inc.saturating_mul(t.interval_ns)));
        } else {
            t.next_expiry = None;
        }
        true
    }

    /// `timerfd_settime(fd, flags, new_value, old_value)`: arma/desarma o
    /// timer. `new_value`/`old_value` são `struct itimerspec` (intervalo e
    /// valor, 32 bytes cada).
    fn timerfd_settime(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (fd, flags, new_ptr, old_ptr) = (a[0], a[1], a[2], a[3]);
        if flags & !3 != 0 {
            return err(EINVAL);
        }
        let Some(of) = self.files.get(&fd) else {
            return err(EBADF);
        };
        let FileData::Timerfd { id } = of.data else {
            return err(EBADF);
        };
        if new_ptr == 0 {
            return err(EFAULT);
        }
        let interval_ns = match Self::read_timespec_ns(memory, new_ptr) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let value_ns = match Self::read_timespec_ns(memory, new_ptr + 16) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let now = self.now_ns();
        let base_ns = REALTIME_BASE_SECS * 1_000_000_000;
        let clockid = self.timerfds.get(&id).map(|t| t.clockid).unwrap_or(1);
        if old_ptr != 0 {
            let (remaining_ns, old_interval) = match self.timerfds.get(&id) {
                Some(t) => (
                    t.next_expiry.map(|e| e.saturating_sub(now)).unwrap_or(0),
                    t.interval_ns,
                ),
                None => (0, 0),
            };
            let mut buf = [0u8; 32];
            buf[0..16].copy_from_slice(&Self::nanos_to_timespec_bytes(old_interval));
            buf[16..32].copy_from_slice(&Self::nanos_to_timespec_bytes(remaining_ns));
            if write_guest(memory, old_ptr, &buf).is_err() {
                return err(EFAULT);
            }
        }
        let realtime = clockid == 0 || clockid == 5;
        let next_expiry = if value_ns == 0 {
            None
        } else if flags & 1 != 0 {
            // TFD_TIMER_ABSTIME: converte o instante absoluto para o relógio
            // monotônico interno.
            let mono = if realtime {
                value_ns.saturating_sub(base_ns)
            } else {
                value_ns
            };
            Some(mono)
        } else {
            Some(now.saturating_add(value_ns))
        };
        let Some(t) = self.timerfds.get_mut(&id) else {
            return err(EBADF);
        };
        t.interval_ns = interval_ns;
        t.next_expiry = next_expiry;
        t.ticks = 0;
        // O timer pode estar em outro processo; o wake/poll é feito no pump.
        ok(0)
    }

    /// `timerfd_gettime(fd, curr_value)`: tempo restante + intervalo.
    fn timerfd_gettime(&self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (fd, curr_ptr) = (a[0], a[1]);
        let Some(of) = self.files.get(&fd) else {
            return err(EBADF);
        };
        let FileData::Timerfd { id } = of.data else {
            return err(EBADF);
        };
        let Some(t) = self.timerfds.get(&id) else {
            return err(EBADF);
        };
        let now = self.now_ns();
        let remaining = t.next_expiry.map(|e| e.saturating_sub(now)).unwrap_or(0);
        let mut buf = [0u8; 32];
        buf[0..16].copy_from_slice(&Self::nanos_to_timespec_bytes(t.interval_ns));
        buf[16..32].copy_from_slice(&Self::nanos_to_timespec_bytes(remaining));
        if curr_ptr != 0 && write_guest(memory, curr_ptr, &buf).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    fn timerfd_read(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        buf: u64,
        count: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (id, nonblock) = {
            let Some(of) = self.files.get(&fd) else {
                return err(EBADF);
            };
            let FileData::Timerfd { id } = of.data else {
                return err(EBADF);
            };
            (id, of.status_flags & O_NONBLOCK != 0)
        };
        if count < 8 {
            return err(EINVAL);
        }
        let now = self.now_ns();
        self.timerfd_update(id, now);
        let ticks = match self.timerfds.get_mut(&id) {
            Some(t) if t.ticks > 0 => {
                let v = t.ticks;
                t.ticks = 0;
                v
            }
            Some(_) => 0,
            None => return err(EBADF),
        };
        if ticks == 0 {
            if nonblock {
                return err(EAGAIN);
            }
            let logical = self.logical_tid(thread_id);
            if let Some(t) = self.timerfds.get_mut(&id) {
                if let Some(w) = t.waiters.iter_mut().find(|w| w.logical == logical) {
                    w.buf = buf;
                } else {
                    t.waiters.push(TimerfdWaiter { logical, buf });
                }
            }
            return SyscallDisposition::Block {
                token: PendingOpId::from_raw(logical),
            };
        }
        if write_guest(memory, buf, &ticks.to_le_bytes()).is_err() {
            return err(EFAULT);
        }
        ok(8)
    }

    /// `revents` de um fd para os `events` pedidos (POLLIN/POLLOUT/...).
    /// `logical` identifica a thread (sinais pendentes de signalfd).
    fn poll_revents(&self, fd: i64, events: u16, logical: u64) -> u16 {
        if fd < 0 {
            return 0;
        }
        let fd = fd as u64;
        let mask = events | POLLERR | POLLHUP | POLLNVAL;
        if let Some(of) = self.files.get(&fd) {
            match &of.data {
                FileData::Pipe { pipe_id, write } => {
                    let Some(p) = self.pipes.get(pipe_id) else {
                        return POLLNVAL;
                    };
                    let mut r = 0u16;
                    if *write {
                        if p.readers == 0 {
                            r |= POLLERR;
                        } else {
                            r |= POLLOUT;
                        }
                    } else {
                        if !p.buf.is_empty() {
                            r |= POLLIN;
                        }
                        if p.writers == 0 {
                            r |= POLLHUP;
                        }
                    }
                    r & mask
                }
                FileData::Eventfd { id } => {
                    let Some(ef) = self.eventfds.get(id) else {
                        return POLLNVAL;
                    };
                    let mut r = POLLOUT;
                    if ef.counter > 0 {
                        r |= POLLIN;
                    }
                    r & mask
                }
                FileData::Signalfd { id } => {
                    let Some(sf) = self.signalfds.get(id) else {
                        return POLLNVAL;
                    };
                    let mut r = 0u16;
                    let pend = self.sig_pending.get(&logical).copied().unwrap_or(0);
                    if pend & sf.mask != 0 {
                        r |= POLLIN;
                    }
                    r & mask
                }
                FileData::Timerfd { id } => {
                    let Some(tf) = self.timerfds.get(id) else {
                        return POLLNVAL;
                    };
                    let now = self.now_ns();
                    let due = tf.ticks > 0 || tf.next_expiry.is_some_and(|exp| exp <= now);
                    (if due { POLLIN } else { 0 }) & mask
                }
                FileData::Host(_)
                | FileData::Mem { .. }
                | FileData::Memfd { .. }
                | FileData::Zero
                | FileData::Console { .. } => (POLLIN | POLLOUT) & mask,
                FileData::Dir { .. } | FileData::Epoll { .. } => POLLIN & mask,
                FileData::Socket { id } => {
                    let Some(st) = self.sockets.get(id) else {
                        return POLLNVAL;
                    };
                    let mut r = 0u16;
                    if st.listening {
                        if !st.pending.is_empty() {
                            r |= POLLIN;
                        }
                    } else if st.rx_pipe == 0 && st.tx_pipe == 0 {
                        // Não conectado: dgram pode enviar com endereço.
                        if st.datagram {
                            r |= POLLOUT;
                        }
                    } else {
                        if st.rx_pipe != 0 {
                            if let Some(rx) = self.pipes.get(&st.rx_pipe) {
                                if st.read_closed {
                                    r |= POLLHUP;
                                } else {
                                    let avail = if st.datagram {
                                        rx.buf.len() >= 4
                                    } else {
                                        !rx.buf.is_empty()
                                    };
                                    if avail {
                                        r |= POLLIN;
                                    }
                                    if rx.writers == 0 {
                                        r |= POLLHUP;
                                    }
                                }
                            }
                        }
                        if st.tx_pipe != 0 {
                            if let Some(tx) = self.pipes.get(&st.tx_pipe) {
                                if st.write_closed || tx.readers == 0 {
                                    r |= POLLERR;
                                } else {
                                    r |= POLLOUT;
                                }
                            }
                        } else if st.datagram && !st.write_closed {
                            // dgram vinculado sem connect: ainda pode enviar.
                            r |= POLLOUT;
                        }
                    }
                    r & mask
                }
            }
        } else if fd <= 2 {
            (POLLIN | POLLOUT) & mask
        } else {
            POLLNVAL
        }
    }

    /// Acorda pollers cujos fds ficaram prontos, gravando `revents` no array
    /// do guest e deixando `x0 = nº de fds prontos`.
    fn notify_pollers(&mut self, memory: &mut GuestMemory) {
        self.serve_pending_splices(memory);
        self.serve_pending_tee_vmsplice(memory);
        self.notify_epollers(memory);
        if self.poll_waiters.is_empty() {
            return;
        }
        let waiters = std::mem::take(&mut self.poll_waiters);
        for w in waiters {
            let mut ready = 0u64;
            let mut revents: Vec<u16> = Vec::with_capacity(w.fds.len());
            for &(fd, events) in &w.fds {
                let r = self.poll_revents(fd, events, w.logical);
                if fd >= 0 && r != 0 {
                    ready += 1;
                }
                revents.push(r);
            }
            if ready == 0 {
                self.poll_waiters.push(w);
                continue;
            }
            for (i, &r) in revents.iter().enumerate() {
                let addr = w.fds_ptr + (i as u64) * 8 + 6;
                let _ = write_guest(memory, addr, &r.to_le_bytes());
            }
            self.wake_with_x0(w.logical, ready as i64);
        }
    }

    /// Como `notify_pollers`, mas sem acesso à `GuestMemory` (chamado do pump
    /// após expirar timerfds): grava `revents`/eventos via `queue_write`, que
    /// o runtime aplica na memória do processo da thread acordada.
    fn notify_pollers_queued(&mut self) {
        self.notify_epollers_queued();
        if self.poll_waiters.is_empty() {
            return;
        }
        let waiters = std::mem::take(&mut self.poll_waiters);
        let mut kept = Vec::new();
        for w in waiters {
            let mut ready = 0u64;
            let mut revents: Vec<u16> = Vec::with_capacity(w.fds.len());
            for &(fd, events) in &w.fds {
                let r = self.poll_revents(fd, events, w.logical);
                if fd >= 0 && r != 0 {
                    ready += 1;
                }
                revents.push(r);
            }
            if ready == 0 {
                kept.push(w);
                continue;
            }
            for (i, &r) in revents.iter().enumerate() {
                let addr = w.fds_ptr + (i as u64) * 8 + 6;
                self.queue_write(w.logical, addr, &r.to_le_bytes());
            }
            self.wake_with_x0(w.logical, ready as i64);
        }
        self.poll_waiters = kept;
    }

    fn notify_epollers_queued(&mut self) {
        let ids: Vec<u64> = self.epolls.keys().copied().collect();
        for id in ids {
            let waiters = match self.epolls.get_mut(&id) {
                Some(e) => std::mem::take(&mut e.waiters),
                None => continue,
            };
            if waiters.is_empty() {
                continue;
            }
            let mut kept = Vec::new();
            for w in waiters {
                let ready = self.epoll_collect(id, w.maxevents, w.logical);
                if ready.is_empty() {
                    kept.push(w);
                    continue;
                }
                for (i, (ev, data)) in ready.iter().enumerate() {
                    let mut buf = [0u8; 16];
                    buf[0..4].copy_from_slice(&ev.to_le_bytes());
                    buf[8..16].copy_from_slice(&data.to_le_bytes());
                    self.queue_write(w.logical, w.events_ptr + (i as u64) * 16, &buf);
                }
                self.wake_with_x0(w.logical, ready.len() as i64);
            }
            if let Some(e) = self.epolls.get_mut(&id) {
                e.waiters = kept;
            }
        }
    }

    /// Expira timerfds em `now`, acumula ticks e atende leitores bloqueados
    /// (o valor lido vai por `queue_write`). Devolve quantos timers expiraram.
    fn expire_timers(&mut self, now_ns: u64) -> usize {
        let ids: Vec<u64> = self.timerfds.keys().copied().collect();
        let mut count = 0usize;
        for id in ids {
            if self.timerfd_update(id, now_ns) {
                count += 1;
            }
            loop {
                let waiter = match self.timerfds.get_mut(&id) {
                    Some(t) if t.ticks > 0 && !t.waiters.is_empty() => {
                        let v = t.ticks;
                        t.ticks = 0;
                        Some((v, t.waiters.remove(0)))
                    }
                    _ => None,
                };
                let Some((ticks, w)) = waiter else {
                    break;
                };
                self.queue_write(w.logical, w.buf, &ticks.to_le_bytes());
                self.wake_with_x0(w.logical, 8);
            }
        }
        count
    }

    /// `ppoll(fds, nfds, tmo_p, sigmask, sigsetsize)`: espera prontidão nos
    /// fds com timeout opcional (relativo, ns monotônicos). Devolve o número
    /// de fds com `revents != 0`, ou 0 no timeout.
    fn ppoll(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (fds_ptr, nfds, tmo_ptr) = (a[0], a[1], a[2]);
        let nfds = nfds.min(256) as usize;
        let mut fds: Vec<(i64, u16)> = Vec::with_capacity(nfds);
        for i in 0..nfds {
            let base = fds_ptr + (i as u64) * 8;
            let mut ent = [0u8; 8];
            if read_guest(memory, base, &mut ent).is_err() {
                return err(EFAULT);
            }
            let fd = i32::from_le_bytes(ent[0..4].try_into().unwrap()) as i64;
            let events = u16::from_le_bytes(ent[4..6].try_into().unwrap());
            fds.push((fd, events));
        }
        let now = self.now_ns();
        let logical = self.logical_tid(thread_id);
        let deadline_ns = if tmo_ptr == 0 {
            None
        } else {
            let ns = match Self::read_timespec_ns(memory, tmo_ptr) {
                Ok(ns) => ns,
                Err(e) => return err(e),
            };
            Some(now.saturating_add(ns))
        };
        let mut ready = 0u64;
        for (i, &(fd, events)) in fds.iter().enumerate() {
            let r = self.poll_revents(fd, events, logical);
            if fd >= 0 && r != 0 {
                ready += 1;
            }
            let addr = fds_ptr + (i as u64) * 8 + 6;
            if write_guest(memory, addr, &r.to_le_bytes()).is_err() {
                return err(EFAULT);
            }
        }
        if ready > 0 {
            return ok(ready);
        }
        if let Some(dl) = deadline_ns {
            if dl <= now {
                return ok(0);
            }
        }
        if nfds == 0 && deadline_ns.is_none() {
            return ok(0);
        }
        self.poll_waiters.push(PollWaiter {
            logical,
            fds_ptr,
            fds,
            deadline_ns,
        });
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// `epoll_create1(flags)`: cria instância de epoll (só aceita CLOEXEC).
    fn epoll_create1(&mut self, flags: u64) -> SyscallDisposition {
        if flags & !0o2000000 != 0 {
            return err(EINVAL);
        }
        let id = self.next_epoll_id;
        self.next_epoll_id += 1;
        let owner_pid = self.active_pid;
        self.epolls.insert(
            id,
            EpollState {
                refs: 1,
                owner_pid,
                ..Default::default()
            },
        );
        let fd = self.next_fd;
        self.next_fd += 1;
        let mut of = OpenFile::epoll(id);
        of.cloexec = flags & O_CLOEXEC != 0;
        self.files.insert(fd, of);
        ok(fd)
    }

    /// `epoll_ctl(epfd, op, fd, event)`: ADD(1)/DEL(2)/MOD(3). No arm64 o
    /// `struct epoll_event` tem 16 bytes (`events` u32 em 0, `data` u64 em 8).
    fn epoll_ctl(
        &mut self,
        epfd: u64,
        op: u64,
        fd: u64,
        event_ptr: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let Some(of) = self.files.get(&epfd) else {
            return err(EBADF);
        };
        let FileData::Epoll { id } = of.data else {
            return err(EINVAL);
        };
        if fd == epfd {
            return err(EINVAL);
        }
        if fd > 2 && !self.files.contains_key(&fd) {
            return err(EBADF);
        }
        match op {
            1 | 3 => {
                let mut ev = [0u8; 16];
                if read_guest(memory, event_ptr, &mut ev).is_err() {
                    return err(EFAULT);
                }
                let events = u32::from_le_bytes(ev[0..4].try_into().unwrap());
                let data = u64::from_le_bytes(ev[8..16].try_into().unwrap());
                let Some(e) = self.epolls.get_mut(&id) else {
                    return err(EBADF);
                };
                if op == 1 {
                    if e.items.contains_key(&fd) {
                        return err(EEXIST);
                    }
                    e.items.insert(fd, (events, data));
                } else {
                    let Some(it) = e.items.get_mut(&fd) else {
                        return err(ENOENT);
                    };
                    *it = (events, data);
                }
                ok(0)
            }
            2 => {
                let Some(e) = self.epolls.get_mut(&id) else {
                    return err(EBADF);
                };
                if e.items.remove(&fd).is_none() {
                    return err(ENOENT);
                }
                ok(0)
            }
            _ => err(EINVAL),
        }
    }

    /// Eventos prontos de uma instância epoll: `(revents, data)` até maxevents.
    fn epoll_collect(&self, id: u64, maxevents: usize, logical: u64) -> Vec<(u32, u64)> {
        let Some(e) = self.epolls.get(&id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (&fd, &(events, data)) in &e.items {
            if out.len() >= maxevents {
                break;
            }
            let r = self.poll_revents(fd as i64, (events & 0xFFFF) as u16, logical);
            if r != 0 {
                out.push((r as u32, data));
            }
        }
        out
    }

    /// `epoll_pwait(epfd, events, maxevents, timeout_ms, sigmask, sigsetsize)`.
    fn epoll_pwait(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (epfd, events_ptr, maxevents, timeout_ms) = (a[0], a[1], a[2], a[3] as i32 as i64);
        let Some(of) = self.files.get(&epfd) else {
            return err(EBADF);
        };
        let FileData::Epoll { id } = of.data else {
            return err(EINVAL);
        };
        let maxevents = maxevents.min(1024) as usize;
        if maxevents == 0 {
            return err(EINVAL);
        }
        let now = self.now_ns();
        let logical = self.logical_tid(thread_id);
        let deadline_ns = if timeout_ms < 0 {
            None
        } else {
            Some(now.saturating_add((timeout_ms as u64).saturating_mul(1_000_000)))
        };
        let ready = self.epoll_collect(id, maxevents, logical);
        if !ready.is_empty() {
            for (i, (ev, data)) in ready.iter().enumerate() {
                let mut buf = [0u8; 16];
                buf[0..4].copy_from_slice(&ev.to_le_bytes());
                buf[8..16].copy_from_slice(&data.to_le_bytes());
                if write_guest(memory, events_ptr + (i as u64) * 16, &buf).is_err() {
                    return err(EFAULT);
                }
            }
            return ok(ready.len() as u64);
        }
        if let Some(dl) = deadline_ns {
            if dl <= now {
                return ok(0);
            }
        }
        if let Some(e) = self.epolls.get_mut(&id) {
            e.waiters.push(EpollWaiter {
                logical,
                events_ptr,
                maxevents,
                deadline_ns,
            });
        }
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// Acorda waiters de `epoll_pwait` cujos fds ficaram prontos, gravando os
    /// `struct epoll_event` (16 bytes) no array do guest.
    fn notify_epollers(&mut self, memory: &mut GuestMemory) {
        if self.epolls.values().all(|e| e.waiters.is_empty()) {
            return;
        }
        let ids: Vec<u64> = self.epolls.keys().copied().collect();
        for id in ids {
            let Some(e) = self.epolls.get_mut(&id) else {
                continue;
            };
            let waiters = std::mem::take(&mut e.waiters);
            let mut kept = Vec::new();
            for w in waiters {
                let ready = self.epoll_collect(id, w.maxevents, w.logical);
                if ready.is_empty() {
                    kept.push(w);
                    continue;
                }
                let mut okw = true;
                for (i, (ev, data)) in ready.iter().enumerate() {
                    let mut buf = [0u8; 16];
                    buf[0..4].copy_from_slice(&ev.to_le_bytes());
                    buf[8..16].copy_from_slice(&data.to_le_bytes());
                    if write_guest(memory, w.events_ptr + (i as u64) * 16, &buf).is_err() {
                        okw = false;
                        break;
                    }
                }
                let rv = if okw {
                    ready.len() as i64
                } else {
                    -(EFAULT as i64)
                };
                self.wake_with_x0(w.logical, rv);
            }
            if let Some(e) = self.epolls.get_mut(&id) {
                e.waiters = kept;
            }
        }
    }

    fn read_common(
        &mut self,
        thread_id: GuestThreadId,
        fd: u64,
        buf: u64,
        count: u64,
        offset: Option<u64>,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        match self.files.get(&fd).map(|o| &o.data) {
            Some(FileData::Pipe { .. }) => {
                return self.pipe_read(thread_id, fd, buf, count, memory);
            }
            Some(FileData::Eventfd { .. }) => {
                return self.eventfd_read(thread_id, fd, buf, count, memory);
            }
            Some(FileData::Signalfd { .. }) => {
                return self.signalfd_read(thread_id, fd, buf, count, memory);
            }
            Some(FileData::Timerfd { .. }) => {
                let d = self.timerfd_read(thread_id, fd, buf, count, memory);
                self.notify_pollers(memory);
                return d;
            }
            Some(FileData::Socket { .. }) => {
                return self.socket_read(thread_id, fd, buf, count, memory);
            }
            _ => {}
        }
        let len = count.min(MAX_IO_BYTES as u64) as usize;
        let Some(of) = self.files.get_mut(&fd) else {
            return err(EBADF);
        };
        let mut data = vec![0u8; len];
        let n = match of.read_into(offset, &mut data) {
            Ok(n) => n,
            Err(_) => return err(EINVAL),
        };
        if n > 0 && write_guest(memory, buf, &data[..n]).is_err() {
            return err(EFAULT);
        }
        ok(n as u64)
    }

    fn lseek(&mut self, fd: u64, offset: u64, whence: u64) -> SyscallDisposition {
        let Some(of) = self.files.get_mut(&fd) else {
            return err(EBADF);
        };
        let pos = match whence {
            0 => offset as i64, // SEEK_SET
            1 => match of.position() {
                Ok(cur) => cur as i64 + offset as i64,
                Err(_) => return err(EINVAL),
            },
            2 => match of.length() {
                Ok(end) => end as i64 + offset as i64,
                Err(_) => return err(EINVAL),
            },
            _ => return err(EINVAL),
        };
        if pos < 0 || of.seek_to(pos as u64).is_err() {
            return err(EINVAL);
        }
        ok(pos as u64)
    }

    /// `getdents64(fd, dirp, count)`: escreve registros `linux_dirent64`
    /// (d_ino u64, d_off s64, d_reclen u16, d_type u8, d_name NUL, pad 8).
    fn getdents64(
        &mut self,
        fd: u64,
        dirp: u64,
        count: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let Some(of) = self.files.get_mut(&fd) else {
            return err(EBADF);
        };
        let FileData::Dir { entries, pos } = &mut of.data else {
            return err(ENOTDIR);
        };
        let mut out = Vec::new();
        let limit = count as usize;
        let mut idx = *pos;
        while idx < entries.len() {
            let (name, dtype) = &entries[idx];
            let reclen = (19 + name.len() + 1 + 7) & !7;
            if out.len() + reclen > limit {
                break;
            }
            let mut rec = vec![0u8; reclen];
            rec[0..8].copy_from_slice(&((idx as u64) + 1).to_le_bytes()); // d_ino
            rec[8..16].copy_from_slice(&((idx as u64) + 1).to_le_bytes()); // d_off
            rec[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
            rec[18] = *dtype;
            rec[19..19 + name.len()].copy_from_slice(name.as_bytes());
            out.extend_from_slice(&rec);
            idx += 1;
        }
        if out.is_empty() {
            // Fim do diretório (0) ou buffer pequeno demais (EINVAL).
            if idx < entries.len() {
                return err(EINVAL);
            }
            return ok(0);
        }
        *pos = idx;
        if write_guest(memory, dirp, &out).is_err() {
            return err(EFAULT);
        }
        ok(out.len() as u64)
    }

    fn fstat(&self, fd: u64, statbuf: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        let Some(of) = self.files.get(&fd) else {
            return err(EBADF);
        };
        let mut out = [0u8; STAT_SIZE];
        if !of.fstat_bytes(&mut out) {
            return err(EBADF);
        }
        if write_guest(memory, statbuf, &out).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    fn newfstatat(
        &self,
        dirfd: u64,
        pathname: u64,
        statbuf: u64,
        flags: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let Some(path) = read_c_string(memory, pathname, MAX_PATH) else {
            return err(EFAULT);
        };
        let mut out = [0u8; STAT_SIZE];
        if path == "/dev/__properties__" || path == "/dev/__properties__/" {
            fill_stat_raw(4096, true, &mut out);
            if write_guest(memory, statbuf, &out).is_err() {
                return err(EFAULT);
            }
            return ok(0);
        }
        if let Some(data) = self.property_file(&path) {
            fill_stat_raw(data.len() as u64, false, &mut out);
            if write_guest(memory, statbuf, &out).is_err() {
                return err(EFAULT);
            }
            return ok(0);
        }
        // /proc sintético: /proc/self/exe -> linker64 do sysroot; /proc/self/fd/N -> arquivo do fd.
        if path == "/proc/self/exe" || path == "/proc/thread-self/exe" {
            let exe = self.proc_exe_for(self.active_pid);
            let Some(host) = self.resolve_guest_path(AT_FDCWD, &exe) else {
                return err(ENOENT);
            };
            let Ok(meta) = std::fs::metadata(host) else {
                return err(ENOENT);
            };
            fill_stat(&meta, &mut out);
        } else if let Some(rest) = path.strip_prefix("/proc/self/fd/") {
            match rest.parse::<u64>().ok().and_then(|fd| self.files.get(&fd)) {
                Some(of) => {
                    if !of.fstat_bytes(&mut out) {
                        return err(ENOENT);
                    }
                }
                None => return err(ENOENT),
            }
        } else {
            let Some(host_path) = self.resolve_guest_path(dirfd, &path) else {
                return err(ENOENT);
            };
            let meta = if flags & 0x100 != 0 {
                // AT_SYMLINK_NOFOLLOW: sysroot host não tem symlinks.
                std::fs::symlink_metadata(&host_path)
            } else {
                std::fs::metadata(&host_path)
            };
            let Ok(meta) = meta else {
                return err(ENOENT);
            };
            fill_stat(&meta, &mut out);
        }
        if write_guest(memory, statbuf, &out).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    fn readlinkat(
        &self,
        dirfd: u64,
        pathname: u64,
        buf: u64,
        bufsiz: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let Some(path) = read_c_string(memory, pathname, MAX_PATH) else {
            return err(EFAULT);
        };
        let target: Option<String> = match path.as_str() {
            "/proc/self/exe" | "/proc/thread-self/exe" => Some(self.proc_exe_for(self.active_pid)),
            "/proc/self/cwd" | "/proc/thread-self/cwd" => Some(self.cwd.clone()),
            "/proc/self/root" | "/proc/thread-self/root" => Some("/".to_string()),
            _ => {
                if let Some(rest) = path.strip_prefix("/proc/self/fd/") {
                    rest.parse::<u64>()
                        .ok()
                        .and_then(|fd| self.files.get(&fd))
                        .map(|of| of.guest_path.to_string_lossy().replace('\\', "/"))
                } else {
                    // Host não tem symlink; devolve EINVAL se existir, ENOENT se não.
                    let host = self.resolve_guest_path(dirfd, &path);
                    match host {
                        Some(p) if p.exists() => return err(EINVAL),
                        _ => None,
                    }
                }
            }
        };
        let Some(target) = target else {
            return err(ENOENT);
        };
        let bytes = target.as_bytes();
        let n = bytes.len().min(bufsiz as usize);
        if write_guest(memory, buf, &bytes[..n]).is_err() {
            return err(EFAULT);
        }
        ok(n as u64)
    }

    /// `struct statfs` do aarch64 (120 bytes; campos `u64` + `f_fsid` 8 B).
    fn statfs_into(&self, addr: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        let mut out = [0u8; 120];
        // f_type EXT4_SUPER_MAGIC; bsize/frsize 4096; namelen 255; flags ST_VALID.
        out[0..8].copy_from_slice(&0xEF53u64.to_le_bytes());
        out[8..16].copy_from_slice(&(PAGE_SIZE).to_le_bytes());
        out[16..24].copy_from_slice(&0x10_0000u64.to_le_bytes()); // f_blocks
        out[24..32].copy_from_slice(&0x0C_0000u64.to_le_bytes()); // f_bfree
        out[32..40].copy_from_slice(&0x0C_0000u64.to_le_bytes()); // f_bavail
        out[40..48].copy_from_slice(&0x1000u64.to_le_bytes()); // f_files
        out[48..56].copy_from_slice(&0x0FF0u64.to_le_bytes()); // f_ffree
        out[64..72].copy_from_slice(&255u64.to_le_bytes()); // f_namelen
        out[72..80].copy_from_slice(&(PAGE_SIZE).to_le_bytes()); // f_frsize
        out[80..88].copy_from_slice(&0x20u64.to_le_bytes()); // f_flags
        if write_guest(memory, addr, &out).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    fn faccessat(&self, dirfd: u64, pathname: u64, memory: &GuestMemory) -> SyscallDisposition {
        let Some(path) = read_c_string(memory, pathname, MAX_PATH) else {
            return err(EFAULT);
        };
        if synthetic_property_exists(&path) {
            return ok(0);
        }
        match self.resolve_guest_path(dirfd, &path) {
            Some(p) if p.exists() => ok(0),
            _ => err(ENOENT),
        }
    }

    /// Tid lógico da thread: o atribuído por `clone`, ou o GuestThreadId cru
    /// (thread principal) quando não há binding.
    pub fn logical_tid(&self, thread_id: GuestThreadId) -> u64 {
        if let Some(v) = self.real_to_logical.get(&thread_id) {
            return *v;
        }
        // O bionic usa o PID como tid da thread principal
        // (__libc_init_main_thread: main_thread.tid = __getpid()), enquanto
        // gettid() das outras threads devolve o tid logico do clone. A
        // thread inicial do scheduler e sempre a primeira (raw 1).
        if thread_id.raw() == 1 {
            self.pid as u64
        } else {
            thread_id.raw()
        }
    }

    /// Thread real correspondente a um tid lógico (inverso de `logical_tid`).
    pub fn real_of_logical(&self, logical: u64) -> GuestThreadId {
        if let Some(real) = self.logical_to_real.get(&logical) {
            return *real;
        }
        if logical == self.pid as u64 {
            return GuestThreadId::from_raw(1);
        }
        GuestThreadId::from_raw(logical)
    }

    /// pid do processo da thread (líder forkado tem pid próprio = seu tid).
    pub fn pid_of(&self, logical: u64) -> u64 {
        self.thread_pid
            .get(&logical)
            .copied()
            .unwrap_or(self.pid as u64)
    }

    /// Process group id de um processo (padrão: o próprio pid).
    fn pgid_of(&self, pid: u64) -> u64 {
        self.proc_pgid.get(&pid).copied().unwrap_or(pid)
    }

    /// Session id de um processo (padrão: o próprio pid).
    fn sid_of(&self, pid: u64) -> u64 {
        self.proc_sid.get(&pid).copied().unwrap_or(pid)
    }

    /// Pids vivos (o processo principal do driver + filhos ainda não
    /// coletados por wait4/waitid).
    fn live_pids(&self) -> Vec<u64> {
        let mut out = vec![self.pid as u64];
        for &pid in self.processes.keys() {
            if !out.contains(&pid) {
                out.push(pid);
            }
        }
        out
    }

    /// Se o alvo de `wait4`/`waitid` casa com o filho `pid`.
    /// `-1` = qualquer filho; `0` = mesmo grupo do chamador; `< -1` = grupo
    /// `-target`; `> 0` = pid específico.
    fn wait_target_matches(target: i64, pid: u64, child_pgid: u64, parent_pgid: u64) -> bool {
        match target {
            t if t > 0 => pid == t as u64,
            -1 => true,
            0 => child_pgid == parent_pgid,
            t => child_pgid == t.unsigned_abs(),
        }
    }

    /// Filhos do processo `parent` que casam com o alvo `target`.
    fn matching_children(&self, parent: u64, target: i64) -> Vec<u64> {
        let parent_pgid = self.pgid_of(parent);
        self.processes
            .iter()
            .filter(|(_, info)| info.parent == parent)
            .map(|(pid, _)| *pid)
            .filter(|&pid| Self::wait_target_matches(target, pid, self.pgid_of(pid), parent_pgid))
            .collect()
    }

    fn is_process_leader(&self, logical: u64) -> bool {
        logical == self.pid_of(logical)
    }

    /// Tids lógicos das threads de um processo `pid`.
    fn logical_threads_of_pid(&self, pid: u64) -> Vec<u64> {
        let mut out = vec![pid];
        for &logical in self.logical_to_real.keys() {
            if self.pid_of(logical) == pid && !out.contains(&logical) {
                out.push(logical);
            }
        }
        out
    }

    /// Threads reais (scheduler) pertencentes ao processo `pid`.
    pub fn threads_of_pid(&self, pid: u64) -> Vec<GuestThreadId> {
        let mut out = Vec::new();
        for logical in self.logical_threads_of_pid(pid) {
            let real = self.real_of_logical(logical);
            if !out.contains(&real) {
                out.push(real);
            }
        }
        out
    }

    /// Retira os pedidos de job control (parada/retomada de processo) para o
    /// driver aplicar no scheduler.
    pub fn take_job_requests(&mut self) -> Vec<JobRequest> {
        std::mem::take(&mut self.job_requests)
    }

    /// Para o processo `pid` por job control e enfileira o pedido de parada.
    fn stop_process(&mut self, pid: u64, sig: u64, memory: &mut GuestMemory) {
        if self.proc_stops.contains_key(&pid) {
            return;
        }
        self.proc_stops.insert(pid, sig);
        self.job_requests.push(JobRequest::Stop(pid));
        if pid != self.pid as u64 && self.processes.contains_key(&pid) {
            self.record_child_event(pid, ChildExit::Stopped(sig), memory);
        }
    }

    /// Retoma o processo `pid` (SIGCONT): limpa parada e sinais de parada
    /// pendentes, enfileira `Resume` e notifica `wait4(WCONTINUED)`.
    fn resume_process(&mut self, pid: u64, memory: &mut GuestMemory) {
        if self.proc_stops.remove(&pid).is_some() {
            self.job_requests.push(JobRequest::Resume(pid));
            if pid != self.pid as u64 && self.processes.contains_key(&pid) {
                self.record_child_event(pid, ChildExit::Continued, memory);
            }
        }
        // SIGCONT descarta sinais de parada pendentes (SIGSTOP/TSTP/TTIN/TTOU).
        let stop_bits: u64 = (19..=22).map(|s| 1u64 << (s - 1)).sum();
        for logical in self.logical_threads_of_pid(pid) {
            let cleared = if let Some(pend) = self.sig_pending.get_mut(&logical) {
                let c = *pend & stop_bits;
                *pend &= !stop_bits;
                c
            } else {
                0
            };
            if cleared != 0 {
                for sig in 19..=22u64 {
                    if cleared & (1u64 << (sig - 1)) != 0 {
                        self.sig_pending_info.remove(&(logical, sig));
                    }
                }
            }
        }
    }

    /// Palavra de status do `wait4` no formato Linux (arm64).
    fn child_status_word(event: ChildExit) -> u32 {
        match event {
            ChildExit::Exited(code) => ((code & 0xff) as u32) << 8,
            ChildExit::Signaled(sig) => (sig & 0x7f) as u32,
            ChildExit::Stopped(sig) => (((sig & 0xff) as u32) << 8) | 0x7f,
            ChildExit::Continued => 0xffff,
        }
    }

    fn event_is_terminal(event: ChildExit) -> bool {
        matches!(event, ChildExit::Exited(_) | ChildExit::Signaled(_))
    }

    /// Se o evento deve ser reportado com essas `options` do `wait4`
    /// (`WUNTRACED`/`WSTOPPED`=2, `WCONTINUED`=8, `__WALL`=0x40000000).
    fn event_allowed(event: ChildExit, options: u64) -> bool {
        match event {
            ChildExit::Exited(_) | ChildExit::Signaled(_) => true,
            ChildExit::Stopped(_) => options & (2 | 0x4000_0000) != 0,
            ChildExit::Continued => options & (8 | 0x4000_0000) != 0,
        }
    }

    /// Evento reportável por `waitid` (options WEXITED=4, WSTOPPED=2,
    /// WCONTINUED=8).
    fn waitid_event_allowed(event: ChildExit, options: u64) -> bool {
        match event {
            ChildExit::Exited(_) | ChildExit::Signaled(_) => options & 4 != 0,
            ChildExit::Stopped(_) => options & 2 != 0,
            ChildExit::Continued => options & 8 != 0,
        }
    }

    /// `siginfo_t` (128 bytes) de `waitid`: SIGCHLD com `si_code` CLD_*,
    /// `si_pid` e `si_status`.
    fn waitid_siginfo(event: ChildExit, pid: u64) -> [u8; 128] {
        let (code, status): (i32, i32) = match event {
            ChildExit::Exited(s) => (1, s),
            ChildExit::Signaled(s) => (2, s as i32),
            ChildExit::Stopped(s) => (5, s as i32),
            ChildExit::Continued => (6, 18),
        };
        let mut b = [0u8; 128];
        b[0..4].copy_from_slice(&17i32.to_le_bytes()); // SIGCHLD
        b[8..12].copy_from_slice(&code.to_le_bytes());
        b[16..20].copy_from_slice(&(pid as i32).to_le_bytes());
        b[24..28].copy_from_slice(&status.to_le_bytes());
        b
    }

    /// Remove os livros de um filho terminal já coletado (wait4/waitid).
    fn cleanup_reaped_child(&mut self, pid: u64) {
        self.processes.remove(&pid);
        self.proc_mm.remove(&pid);
        self.proc_pgid.remove(&pid);
        self.proc_sid.remove(&pid);
        self.proc_stops.remove(&pid);
        self.proc_cmdline.remove(&pid);
        self.proc_exe.remove(&pid);
        self.proc_environ.remove(&pid);
    }

    /// Escreve `status` (e zera rusage) de um filho no `wait4` síncrono.
    fn write_wait_status(
        status_ptr: u64,
        rusage_ptr: u64,
        exit: ChildExit,
        memory: &mut GuestMemory,
    ) {
        if status_ptr != 0 {
            let word = Self::child_status_word(exit);
            let _ = write_guest(memory, status_ptr, &word.to_le_bytes());
        }
        if rusage_ptr != 0 {
            let _ = write_guest(memory, rusage_ptr, &[0u8; 144]);
        }
    }

    /// Enfileira uma escrita na memoria de outra thread/processo, aplicada
    /// no inicio da proxima fatia dela pelo driver (Runtime).
    fn queue_write(&mut self, logical: u64, addr: u64, data: &[u8]) {
        self.pending_writes
            .entry(logical)
            .or_default()
            .push((untag(addr), data.to_vec()));
    }

    fn queue_forced_write(&mut self, logical: u64, addr: u64, data: &[u8]) {
        self.pending_force_writes
            .entry(logical)
            .or_default()
            .push((untag(addr), data.to_vec()));
    }

    pub fn take_pending_writes(&mut self, thread_id: GuestThreadId) -> Vec<(u64, Vec<u8>)> {
        let logical = self.logical_tid(thread_id);
        self.pending_writes.remove(&logical).unwrap_or_default()
    }

    /// Registra a saída de um líder de processo e acorda um `wait4` do pai.
    fn record_process_exit(&mut self, logical: u64, code: i32, memory: &mut GuestMemory) {
        self.record_process_exit_kind(logical, ChildExit::Exited(code), memory);
    }

    fn record_process_exit_signaled(&mut self, logical: u64, sig: u64, memory: &mut GuestMemory) {
        self.record_process_exit_kind(logical, ChildExit::Signaled(sig), memory);
    }

    fn record_process_exit_kind(
        &mut self,
        logical: u64,
        exit: ChildExit,
        memory: &mut GuestMemory,
    ) {
        if !self.is_process_leader(logical) {
            return;
        }
        let pid = logical;
        if !self.processes.contains_key(&pid) {
            return;
        }
        self.child_events.entry(pid).or_default().push_back(exit);
        let parent = self.processes.get(&pid).map(|i| i.parent).unwrap_or(0);
        self.wake_child_waiters(pid, parent, memory);
        self.wake_waitid_waiters(pid, parent);
        if Self::event_is_terminal(exit) && parent != 0 {
            self.queue_sigchld(parent, pid, exit);
        }
    }

    /// Registra um evento não-terminal (parada/continuação) de um filho.
    fn record_child_event(&mut self, pid: u64, event: ChildExit, memory: &mut GuestMemory) {
        let Some(info) = self.processes.get(&pid).copied() else {
            return;
        };
        self.child_events.entry(pid).or_default().push_back(event);
        self.wake_child_waiters(pid, info.parent, memory);
        self.wake_waitid_waiters(pid, info.parent);
    }

    /// Acorda um `waitid` bloqueado cujo alvo/options aceita o evento da
    /// frente da fila do filho `pid`.
    fn wake_waitid_waiters(&mut self, pid: u64, parent: u64) {
        let child_pgid = self.pgid_of(pid);
        let parent_pgid = self.pgid_of(parent);
        let mut chosen: Option<usize> = None;
        for (idx, w) in self.wait_id_waiters.iter().enumerate() {
            if w.parent != parent
                || !Self::wait_target_matches(w.target, pid, child_pgid, parent_pgid)
            {
                continue;
            }
            if let Some(front) = self.child_events.get(&pid).and_then(|q| q.front()).copied() {
                if Self::waitid_event_allowed(front, w.options) {
                    chosen = Some(idx);
                    break;
                }
            }
        }
        let Some(pos) = chosen else {
            return;
        };
        let w = self.wait_id_waiters.swap_remove(pos);
        let Some(event) = self.child_events.get(&pid).and_then(|q| q.front()).copied() else {
            return;
        };
        if w.options & 0x0100_0000 == 0 {
            if let Some(q) = self.child_events.get_mut(&pid) {
                q.pop_front();
            }
            if self.child_events.get(&pid).is_some_and(|q| q.is_empty()) {
                self.child_events.remove(&pid);
            }
            if Self::event_is_terminal(event) {
                self.cleanup_reaped_child(pid);
            }
        }
        if w.infop != 0 {
            let info = Self::waitid_siginfo(event, pid);
            self.queue_write(w.logical, w.infop, &info);
        }
        self.wake_with_x0(w.logical, 0);
    }

    /// Acorda um `wait4` bloqueado do pai se o evento da frente da fila do
    /// filho for reportável para as `options` dele.
    fn wake_child_waiters(&mut self, pid: u64, parent: u64, memory: &mut GuestMemory) {
        let child_pgid = self.pgid_of(pid);
        let parent_pgid = self.pgid_of(parent);
        let mut chosen: Option<usize> = None;
        for (idx, w) in self.wait_waiters.iter().enumerate() {
            if w.parent != parent
                || !Self::wait_target_matches(w.target, pid, child_pgid, parent_pgid)
            {
                continue;
            }
            if let Some(front) = self.child_events.get(&pid).and_then(|q| q.front()).copied() {
                if Self::event_allowed(front, w.options) {
                    chosen = Some(idx);
                    break;
                }
            }
        }
        let Some(pos) = chosen else {
            return;
        };
        let w = self.wait_waiters.swap_remove(pos);
        let Some(event) = self.child_events.get_mut(&pid).and_then(|q| q.pop_front()) else {
            return;
        };
        if self.child_events.get(&pid).is_some_and(|q| q.is_empty()) {
            self.child_events.remove(&pid);
        }
        if Self::event_is_terminal(event) {
            self.cleanup_reaped_child(pid);
        }
        // O wait4 dorme no pai: o status vai para a memoria DELE, aplicada no
        // inicio da proxima fatia pelo driver.
        if w.status_ptr != 0 {
            let word = Self::child_status_word(event);
            self.queue_write(w.logical, w.status_ptr, &word.to_le_bytes());
        }
        if w.rusage_ptr != 0 {
            self.queue_write(w.logical, w.rusage_ptr, &[0u8; 144]);
        }
        let _ = memory;
        self.wake_with_x0(w.logical, pid as i64);
    }

    /// Enfileira SIGCHLD para o processo pai quando o filho termina
    /// (Exited/Signaled), se o pai tem handler instalado (ex.: mksh, que
    /// espera o filho com `sigsuspend` + handler de SIGCHLD).
    fn queue_sigchld(&mut self, parent: u64, child_pid: u64, event: ChildExit) {
        let code = match event {
            ChildExit::Exited(_) => 1,   // CLD_EXITED
            ChildExit::Signaled(_) => 2, // CLD_KILLED
            ChildExit::Stopped(_) => 5,  // CLD_STOPPED
            ChildExit::Continued => 6,   // CLD_CONTINUED
        };
        let handler = self
            .proc_sigaction(parent, 17)
            .map(|a| a.handler)
            .unwrap_or(0);
        if handler <= 1 {
            return;
        }
        let bit = 1u64 << 16;
        let entry = self.sig_pending.entry(parent).or_insert(0);
        *entry |= bit;
        self.sig_pending_info
            .insert((parent, 17), (code, 0, child_pid as u32));
        let real = self.real_of_logical(parent);
        if !self.wake_requests.contains(&real) {
            self.wake_requests.push(real);
        }
    }

    /// Terminação por sinal fatal de outra thread (via pump do driver):
    /// robust death + saída do processo + CLEARTID, como no caminho NR_EXIT.
    /// O driver deve ainda marcar a thread como exited no scheduler.
    pub fn handle_signal_termination(
        &mut self,
        thread_id: GuestThreadId,
        sig: u64,
        memory: &mut GuestMemory,
    ) {
        let logical = self.logical_tid(thread_id);
        if self.terminated_by_signal.is_none() {
            self.terminated_by_signal = Some((logical, sig));
        }
        self.handle_thread_exit_robust(logical, memory);
        self.close_fds_on_process_death(logical, memory);
        self.record_process_exit_signaled(logical, sig, memory);
        if let Some(addr) = self.clear_child_tid.remove(&logical) {
            let _ = write_guest(memory, addr, &[0u8; 4]);
            self.wake_futex(untag(addr), usize::MAX, FUTEX_BITSET_MATCH_ANY);
        }
    }

    /// Falta de memória síncrona (SIGSEGV) na thread: entrega ao handler
    /// (se houver, com `si_code`/`si_addr`) ou termina no default/SIG_IGN.
    pub fn handle_memory_fault(
        &mut self,
        thread_id: GuestThreadId,
        addr: u64,
        write: bool,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> MemoryFaultAction {
        let logical = self.logical_tid(thread_id);
        let pid = self.pid_of(logical);
        // Escrita em página COW compartilhada (fork): copia a página e
        // repete a instrução; não vira sinal.
        if write && memory.cow_resolve(addr) {
            return MemoryFaultAction::Resolved;
        }
        let page = addr & !PAGE_MASK;
        // SEGV_MAPERR(1): sem mapeamento; SEGV_ACCERR(2): mapeado/reservado
        // sem permissão para o acesso.
        let si_code: i32 = if memory.is_mapped(page) || self.is_reserved(pid, page) {
            2
        } else {
            1
        };
        let handler = self.proc_sigaction(pid, 11).map(|a| a.handler).unwrap_or(0);
        if handler <= 1 {
            if self.terminated_by_signal.is_none() {
                self.terminated_by_signal = Some((logical, 11));
            }
            self.handle_thread_exit_robust(logical, memory);
            self.close_fds_on_process_death(logical, memory);
            self.record_process_exit_signaled(logical, 11, memory);
            if let Some(tid_addr) = self.clear_child_tid.remove(&logical) {
                let _ = write_guest(memory, tid_addr, &[0u8; 4]);
                self.wake_futex(untag(tid_addr), usize::MAX, FUTEX_BITSET_MATCH_ANY);
            }
            return MemoryFaultAction::Terminated;
        }
        let _ = write;
        match self.sig_deliver_ext(
            logical,
            11,
            0,
            si_code,
            0,
            pid as u32,
            context,
            memory,
            Some(addr),
        ) {
            SigDelivery::Frame(_) => MemoryFaultAction::Handled,
            _ => MemoryFaultAction::Terminated,
        }
    }

    /// `wait4(pid, status, options, rusage)`: coleta eventos de filhos —
    /// saída (sempre), parada (`WUNTRACED`) e continuação (`WCONTINUED`).
    fn wait4(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        // pid_t é 32 bits (int): -1 chega zero-estendido em w0 pelo ABI.
        let target = (a[0] as u32 as i32) as i64;
        let (status_ptr, options, rusage_ptr) = (a[1], a[2], a[3]);
        let logical = self.logical_tid(thread_id);
        let caller_pid = self.pid_of(logical);
        let children = self.matching_children(caller_pid, target);
        if children.is_empty() {
            return err(ECHILD);
        }
        // Procura um evento reportável; eventos não reportáveis para estas
        // options (ex.: parada sem WUNTRACED) são descartados.
        let mut picked: Option<(u64, ChildExit)> = None;
        for &pid in &children {
            while let Some(front) = self.child_events.get(&pid).and_then(|q| q.front()).copied() {
                if let Some(q) = self.child_events.get_mut(&pid) {
                    q.pop_front();
                }
                if self.child_events.get(&pid).is_some_and(|q| q.is_empty()) {
                    self.child_events.remove(&pid);
                }
                if Self::event_allowed(front, options) {
                    picked = Some((pid, front));
                    break;
                }
            }
            if picked.is_some() {
                break;
            }
        }
        if let Some((pid, event)) = picked {
            if Self::event_is_terminal(event) {
                self.cleanup_reaped_child(pid);
            }
            Self::write_wait_status(status_ptr, rusage_ptr, event, memory);
            return ok(pid);
        }
        if options & 1 != 0 {
            return ok(0); // WNOHANG
        }
        self.wait_waiters.push(WaitWaiter {
            logical,
            parent: caller_pid,
            target,
            status_ptr,
            rusage_ptr,
            options,
        });
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// `waitid(which, id, infop, options, rusage)`: coleta estado de filho
    /// preenchendo `siginfo_t` (SIGCHLD/CLD_*). Suporta P_ALL/P_PID,
    /// WEXITED/WSTOPPED/WCONTINUED, WNOHANG e WNOWAIT, síncrono e bloqueante.
    fn waitid(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (which, id, infop, options) = (a[0], a[1], a[2], a[3]);
        if which > 2 {
            return err(EINVAL);
        }
        if options & (4 | 2 | 8) == 0 {
            return err(EINVAL);
        }
        if options & !(1 | 2 | 4 | 8 | 0x0100_0000 | 0x4000_0000 | 0x8000_0000) != 0 {
            return err(EINVAL);
        }
        if infop == 0 {
            return err(EFAULT);
        }
        let logical = self.logical_tid(thread_id);
        let caller_pid = self.pid_of(logical);
        let target: i64 = match which {
            0 => -1, // P_ALL
            1 => {
                // P_PID: id é pid_t (32 bits)
                let pid = (id as u32 as i32) as i64;
                if pid <= 0 {
                    return err(ECHILD);
                }
                pid
            }
            2 => {
                // P_PGID: id 0 usa o grupo do chamador; alvo vira -pgid.
                let pg = (id as u32 as i32) as i64;
                let group = if pg == 0 {
                    self.pgid_of(caller_pid) as i64
                } else if pg > 0 {
                    pg
                } else {
                    return err(ECHILD);
                };
                -group
            }
            _ => return err(EINVAL),
        };
        let children = self.matching_children(caller_pid, target);
        if children.is_empty() {
            return err(ECHILD);
        }
        let mut picked: Option<(u64, ChildExit)> = None;
        for &pid in &children {
            while let Some(front) = self.child_events.get(&pid).and_then(|q| q.front()).copied() {
                if Self::waitid_event_allowed(front, options) {
                    picked = Some((pid, front));
                    break;
                }
                // Descarta eventos não pedidos (ex.: parada sem WSTOPPED).
                if let Some(q) = self.child_events.get_mut(&pid) {
                    q.pop_front();
                }
                if self.child_events.get(&pid).is_some_and(|q| q.is_empty()) {
                    self.child_events.remove(&pid);
                }
            }
            if picked.is_some() {
                break;
            }
        }
        if let Some((pid, event)) = picked {
            if options & 0x0100_0000 == 0 {
                if let Some(q) = self.child_events.get_mut(&pid) {
                    q.pop_front();
                }
                if self.child_events.get(&pid).is_some_and(|q| q.is_empty()) {
                    self.child_events.remove(&pid);
                }
                if Self::event_is_terminal(event) {
                    self.cleanup_reaped_child(pid);
                }
            }
            let info = Self::waitid_siginfo(event, pid);
            if write_guest(memory, infop, &info).is_err() {
                return err(EFAULT);
            }
            return ok(0);
        }
        if options & 1 != 0 {
            // WNOHANG: nenhum filho mudou; zera siginfo.
            let _ = write_guest(memory, infop, &[0u8; 128]);
            return ok(0);
        }
        self.wait_id_waiters.push(WaitIdWaiter {
            logical,
            parent: caller_pid,
            target,
            infop,
            options,
        });
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// `execve(path, argv, envp)`: substitui a imagem do processo pela do
    /// executável do sysroot. Suporta `ET_EXEC` estático e `ET_DYN` (PIE)
    /// dinâmico: o `ET_DYN` vai para `EXEC_MAIN_BIAS` e, havendo `PT_INTERP`
    /// (ex.: `/system/bin/linker64`), o interpretador vai para
    /// `EXEC_LINKER_BIAS` com `AT_BASE`/`AT_PHDR`/`AT_ENTRY`/`AT_PHENT`/
    /// `AT_PHNUM`; o linker real carrega `DT_NEEDED`/relocações. A memória do
    /// processo é trocada (cada processo forkado tem a sua; o pai não é
    /// afetado) e as arenas de mm do processo são reiniciadas.
    fn execve(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (path_ptr, argv_ptr, envp_ptr) = (a[0], a[1], a[2]);
        let logical = self.logical_tid(thread_id);
        let pid = self.pid_of(logical);
        let Some(path) = read_c_string(memory, path_ptr, MAX_PATH) else {
            return err(EFAULT);
        };
        let Some(host) = self.resolve_guest_path(AT_FDCWD, &path) else {
            return err(ENOENT);
        };
        let Ok(bytes) = std::fs::read(&host) else {
            return err(ENOENT);
        };
        let main_elf = match ExecElf::parse(&bytes) {
            Ok(e) => e,
            Err(e) => return err(e),
        };
        // Lê e valida o interpretador (PT_INTERP) antes de destruir a memória.
        let mut interp: Option<(ExecElf, Vec<u8>, u64)> = None;
        if let Some(interp_path) = &main_elf.interp {
            let Some(ihost) = self.resolve_guest_path(AT_FDCWD, interp_path) else {
                return err(ENOENT);
            };
            let Ok(ibytes) = std::fs::read(&ihost) else {
                return err(ENOENT);
            };
            let ielf = match ExecElf::parse(&ibytes) {
                Ok(e) => e,
                Err(e) => return err(e),
            };
            let ibias = if ielf.etype == 3 { EXEC_LINKER_BIAS } else { 0 };
            interp = Some((ielf, ibytes, ibias));
        }
        // Lê argv/envp do guest (antes de desmapear).
        let read_ptr_array = |ptr: u64, memory: &GuestMemory| -> Vec<String> {
            let mut out = Vec::new();
            if ptr == 0 {
                return out;
            }
            for i in 0..64u64 {
                let Some(p) = read_guest_u64(memory, ptr + i * 8).ok() else {
                    break;
                };
                if p == 0 {
                    break;
                }
                match read_c_string(memory, p, MAX_PATH) {
                    Some(s) => out.push(s),
                    None => break,
                }
            }
            out
        };
        let argv = read_ptr_array(argv_ptr, memory);
        let envp = read_ptr_array(envp_ptr, memory);

        // Desmapeia tudo, reinicia as arenas de mm do processo e reseta
        // pendências de sinal/TLS da thread.
        let pages: Vec<u64> = memory.iter_pages().map(|(a, _, _)| a).collect();
        for pg in pages {
            let _ = memory.unmap(pg, PAGE_SIZE);
        }
        self.proc_mm.remove(&pid);
        self.sig_pending.remove(&logical);
        self.sig_suspend_old.remove(&logical);

        let main_bias = if main_elf.etype == 3 {
            EXEC_MAIN_BIAS
        } else {
            0
        };
        let (main_entry, main_phdr) = match main_elf.map_into(&bytes, main_bias, memory) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let mut start_pc = main_entry;
        let mut at_base = 0u64;
        if let Some((ielf, ibytes, ibias)) = &interp {
            match ielf.map_into(ibytes, *ibias, memory) {
                Ok((ientry, _)) => {
                    start_pc = ientry;
                    at_base = *ibias;
                }
                Err(e) => return err(e),
            }
        }

        // Pilha nova (1 MiB em 0x3FF0_0000) com argc/argv/envp/auxv.
        const STACK_BASE: u64 = 0x3FF0_0000;
        const STACK_SIZE: u64 = 0x10_0000;
        if memory
            .map_zeroed(STACK_BASE, STACK_SIZE, PageProtection::READ_WRITE)
            .is_err()
        {
            return err(ENOMEM);
        }
        let mut sp = STACK_BASE + STACK_SIZE;
        let push_str = |memory: &mut GuestMemory, sp: &mut u64, s: &[u8]| -> u64 {
            *sp -= (s.len() + 1) as u64;
            let mut buf = s.to_vec();
            buf.push(0);
            let _ = write_guest(memory, *sp, &buf);
            *sp
        };
        let mut argv_ptrs: Vec<u64> = Vec::new();
        for s in argv.iter().rev() {
            argv_ptrs.push(push_str(memory, &mut sp, s.as_bytes()));
        }
        argv_ptrs.reverse();
        let mut envp_ptrs: Vec<u64> = Vec::new();
        for s in envp.iter().rev() {
            envp_ptrs.push(push_str(memory, &mut sp, s.as_bytes()));
        }
        envp_ptrs.reverse();
        let execfn_ptr = push_str(memory, &mut sp, path.as_bytes());
        sp -= 16;
        let random_ptr = sp;
        let rnd = self.next_random_bytes(16);
        let _ = write_guest(memory, random_ptr, &rnd);
        sp &= !0xF;
        // Layout de auxv igual ao entregue pelo kernel Linux/bionic (e ao do
        // driver de bring-up da sonda).
        let auxv: [(u64, u64); 19] = [
            (3, main_phdr),          // AT_PHDR
            (4, main_elf.phentsize), // AT_PHENT
            (5, main_elf.phnum),     // AT_PHNUM
            (6, 4096),               // AT_PAGESZ
            (7, at_base),            // AT_BASE (interpretador; 0 se estático)
            (8, 0),                  // AT_FLAGS
            (9, main_entry),         // AT_ENTRY
            (11, 0),                 // AT_UID
            (12, 0),                 // AT_EUID
            (13, 0),                 // AT_GID
            (14, 0),                 // AT_EGID
            (16, 0x80),              // AT_HWCAP (CRC32)
            (17, 100),               // AT_CLKTCK
            (23, 0),                 // AT_SECURE
            (25, random_ptr),        // AT_RANDOM
            (26, 0),                 // AT_HWCAP2
            (31, execfn_ptr),        // AT_EXECFN
            (0, 0),                  // AT_NULL
            (0, 0),
        ];
        let argc = argv_ptrs.len() as u64;
        let slots = 1 + (argc as usize + 1) + (envp_ptrs.len() + 1) + auxv.len() * 2 + 2;
        sp -= (slots * 8) as u64;
        sp &= !0xF;
        let mut words: Vec<u64> = Vec::new();
        words.push(argc);
        words.extend_from_slice(&argv_ptrs);
        words.push(0);
        words.extend_from_slice(&envp_ptrs);
        words.push(0);
        for (k, v) in auxv {
            words.push(k);
            words.push(v);
        }
        words.push(0);
        words.push(0);
        for (i, w) in words.iter().enumerate() {
            if write_guest(memory, sp + (i as u64) * 8, &w.to_le_bytes()).is_err() {
                return err(EFAULT);
            }
        }
        // exec bem-sucedido: handlers capturados voltam ao default; SIG_IGN
        // é preservado (POSIX).
        if let Some(actions) = self.sigactions.get_mut(&pid) {
            actions.retain(|_, a| a.handler == 1);
        }
        // exec bem-sucedido: atualiza /proc/self/{exe,cmdline} do processo.
        let full_path = if path.starts_with('/') {
            path.clone()
        } else {
            format!("{}/{}", self.cwd.trim_end_matches('/'), path)
        };
        self.proc_exe.insert(pid, full_path);
        let mut cmdline = Vec::new();
        for arg in &argv {
            cmdline.extend_from_slice(arg.as_bytes());
            cmdline.push(0);
        }
        if cmdline.is_empty() {
            cmdline.extend_from_slice(path.as_bytes());
            cmdline.push(0);
        }
        self.proc_cmdline.insert(pid, cmdline);
        let mut environ = Vec::new();
        for var in &envp {
            environ.extend_from_slice(var.as_bytes());
            environ.push(0);
        }
        self.proc_environ.insert(pid, environ);
        // exec bem-sucedido: fecha fds FD_CLOEXEC do processo.
        let owner = self.active_pid;
        let cloexec_fds: Vec<u64> = self
            .files
            .iter()
            .filter_map(|(&fd, of)| of.cloexec.then_some(fd))
            .collect();
        for fd in cloexec_fds {
            if let Some(of) = self.files.remove(&fd) {
                self.release_open_file(fd, of, owner);
            }
        }
        self.notify_pollers(memory);
        for r in context.x.iter_mut() {
            *r = 0;
        }
        context.sp = sp;
        context.pc = start_pc;
        context.nzcv = 0;
        context.tpidr_el0 = 0;
        ok(0)
    }

    /// Reservas `PROT_NONE` anotadas do processo principal (diagnóstico de
    /// layout de VA).
    pub fn reservations_snapshot(&self) -> Vec<(u64, u64)> {
        self.proc_mm
            .get(&(self.pid as u64))
            .map(|m| m.reservations.clone())
            .unwrap_or_default()
    }

    /// Retira os pedidos de `clone` pendentes (o driver deve criar as threads).
    pub fn take_pending_clones(&mut self) -> Vec<CloneRequest> {
        std::mem::take(&mut self.pending_clones)
    }

    /// Liga o tid lógico (devolvido por `clone`) ao GuestThreadId real criado
    /// pelo scheduler: `gettid`/`set_tid_address` do filho passam a devolver
    /// o tid lógico e os wakeups de futex o encontram.
    pub fn bind_clone(&mut self, logical_tid: u64, real: GuestThreadId) {
        self.logical_to_real.insert(logical_tid, real);
        self.real_to_logical.insert(real, logical_tid);
    }

    /// Tids reais a acordar (futuros `Scheduler::wake`), esvazia a fila.
    pub fn take_wake_requests(&mut self) -> Vec<GuestThreadId> {
        std::mem::take(&mut self.wake_requests)
    }

    /// Relógio monotônico do kernel em nanossegundos: tempo real decorrido
    /// desde `new()` + avanço virtual (nanosleep).
    pub fn now_ns(&self) -> u64 {
        (self.start.elapsed().as_nanos() as u64).wrapping_add(self.virtual_offset_ns)
    }

    /// Retira o valor pendente de x0 para a thread (ao ser acordada): `Some(0)`
    /// para futex acordado, `Some(-ETIMEDOUT)` para timeout.
    pub fn take_pending_x0(&mut self, thread_id: GuestThreadId) -> Option<i64> {
        let logical = self.logical_tid(thread_id);
        self.pending_x0.remove(&logical)
    }

    /// Menor deadline (ns monotônicos) entre futex e poll waiters, ou `None`.
    pub fn next_wait_deadline(&self) -> Option<u64> {
        let futex = self
            .futex_waiters
            .values()
            .flatten()
            .filter_map(|w| w.deadline_ns);
        let poll = self.poll_waiters.iter().filter_map(|w| w.deadline_ns);
        let epoll = self
            .epolls
            .values()
            .flat_map(|e| e.waiters.iter())
            .filter_map(|w| w.deadline_ns);
        let sigwait = self.sigwait_waiters.iter().filter_map(|w| w.deadline_ns);
        let pi = self
            .pi_waiters
            .values()
            .flatten()
            .filter_map(|w| w.deadline_ns);
        let timer = self.timerfds.values().filter_map(|t| t.next_expiry);
        futex
            .chain(poll)
            .chain(epoll)
            .chain(sigwait)
            .chain(pi)
            .chain(timer)
            .min()
    }

    /// Acorda os waiters de futex cujo deadline já venceu: agenda o wake e
    /// deixa `-ETIMEDOUT` pendente em x0. Devolve quantos expiraram.
    pub fn expire_futex_waits(&mut self, now_ns: u64) -> usize {
        let timer_expired = self.expire_timers(now_ns);
        let mut expired: Vec<(u64, u64)> = Vec::new(); // (key, logical)
        self.futex_waiters.retain(|&key, list| {
            list.retain(|w| match w.deadline_ns {
                Some(dl) if dl <= now_ns => {
                    expired.push((key, w.logical));
                    false
                }
                _ => true,
            });
            !list.is_empty()
        });
        for (_key, logical) in &expired {
            self.wake_with_x0(*logical, -(ETIMEDOUT as i64));
        }
        let mut count = expired.len() + timer_expired;
        if timer_expired > 0 {
            self.notify_pollers_queued();
        }
        // Pollers com deadline vencido: retorno 0 (revents já zerados na
        // entrada do ppoll).
        let mut kept = Vec::new();
        for w in std::mem::take(&mut self.poll_waiters) {
            if matches!(w.deadline_ns, Some(dl) if dl <= now_ns) {
                self.wake_with_x0(w.logical, 0);
                count += 1;
            } else {
                kept.push(w);
            }
        }
        self.poll_waiters = kept;
        // Waiters de epoll com deadline vencido: retorno 0.
        let ids: Vec<u64> = self.epolls.keys().copied().collect();
        for id in ids {
            let Some(e) = self.epolls.get_mut(&id) else {
                continue;
            };
            let mut kept = Vec::new();
            for w in std::mem::take(&mut e.waiters) {
                if matches!(w.deadline_ns, Some(dl) if dl <= now_ns) {
                    self.wake_with_x0(w.logical, 0);
                    count += 1;
                } else {
                    kept.push(w);
                }
            }
            if let Some(e) = self.epolls.get_mut(&id) {
                e.waiters = kept;
            }
        }
        // rt_sigtimedwait vencidos: retorno -EAGAIN.
        let mut kept = Vec::new();
        for w in std::mem::take(&mut self.sigwait_waiters) {
            if matches!(w.deadline_ns, Some(dl) if dl <= now_ns) {
                self.wake_with_x0(w.logical, -(EAGAIN as i64));
                count += 1;
            } else {
                kept.push(w);
            }
        }
        self.sigwait_waiters = kept;
        // Waiters de LOCK_PI vencidos: -ETIMEDOUT.
        let mut kept_pi: Vec<(u64, PiWaiter)> = Vec::new();
        for (key, list) in std::mem::take(&mut self.pi_waiters) {
            for w in list {
                if matches!(w.deadline_ns, Some(dl) if dl <= now_ns) {
                    self.wake_with_x0(w.logical, -(ETIMEDOUT as i64));
                    count += 1;
                } else {
                    kept_pi.push((key, w));
                }
            }
        }
        for (key, w) in kept_pi {
            self.pi_waiters.entry(key).or_default().push(w);
        }
        count
    }

    /// Acorda até `max` waiters do endereço `key` cujo bitset casa com
    /// `bitset` (FIFO); cada um recebe x0 = 0 ao retomar.
    fn wake_futex(&mut self, key: u64, max: usize, bitset: u32) -> usize {
        let Some(list) = self.futex_waiters.get_mut(&key) else {
            return 0;
        };
        let mut woken: Vec<u64> = Vec::new();
        list.retain(|w| {
            if woken.len() < max && (w.bitset & bitset) != 0 {
                woken.push(w.logical);
                false
            } else {
                true
            }
        });
        if list.is_empty() {
            self.futex_waiters.remove(&key);
        }
        let n = woken.len();
        for logical in woken {
            let real = self
                .logical_to_real
                .get(&logical)
                .copied()
                .unwrap_or_else(|| self.real_of_logical(logical));
            self.wake_requests.push(real);
            self.pending_x0.insert(logical, 0);
        }
        n
    }

    fn read_futex_word(&self, key: u64, memory: &GuestMemory) -> Result<u32, u64> {
        let mut b = [0u8; 4];
        read_guest(memory, key, &mut b).map_err(|_| EFAULT)?;
        Ok(u32::from_le_bytes(b))
    }

    fn write_futex_word(&self, key: u64, val: u32, memory: &mut GuestMemory) -> bool {
        write_guest(memory, key, &val.to_le_bytes()).is_ok()
    }

    /// Deadline absoluto de um futex PI (timeout é absoluto; o relógio é
    /// REALTIME se o bit 0x100 estiver no op, senão MONOTONIC).
    fn pi_deadline(
        &self,
        op: u64,
        timeout_ptr: u64,
        memory: &GuestMemory,
    ) -> Result<Option<u64>, u64> {
        if timeout_ptr == 0 {
            return Ok(None);
        }
        let ns = Self::read_timespec_ns(memory, timeout_ptr)?;
        let now = self.now_ns();
        let dl = if op & FUTEX_CLOCK_REALTIME != 0 {
            ns.saturating_sub(REALTIME_BASE_SECS * 1_000_000_000)
        } else {
            ns
        };
        if dl <= now {
            return Err(ETIMEDOUT);
        }
        Ok(Some(dl))
    }

    /// `FUTEX_LOCK_PI(uaddr, timeout)`: bits TID/WAITERS/OWNER_DIED na palavra.
    fn futex_lock_pi(
        &mut self,
        thread_id: GuestThreadId,
        key: u64,
        op: u64,
        timeout_ptr: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        let word = match self.read_futex_word(key, memory) {
            Ok(w) => w,
            Err(e) => return err(e),
        };
        let owner = word & FUTEX_TID_MASK;
        if owner == logical as u32 {
            return err(EDEADLK);
        }
        if word & FUTEX_OWNER_DIED != 0 {
            // Dono anterior morreu: tomamos a posse e avisamos EOWNERDEAD.
            let waiters = self
                .pi_waiters
                .get(&key)
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            let nw = (logical as u32) | if waiters { FUTEX_WAITERS } else { 0 };
            if !self.write_futex_word(key, nw, memory) {
                return err(EFAULT);
            }
            return err(EOWNERDEAD);
        }
        if word == 0 {
            if !self.write_futex_word(key, logical as u32, memory) {
                return err(EFAULT);
            }
            return ok(0);
        }
        let deadline_ns = match self.pi_deadline(op, timeout_ptr, memory) {
            Ok(d) => d,
            Err(e) => return err(e),
        };
        if !self.write_futex_word(key, word | FUTEX_WAITERS, memory) {
            return err(EFAULT);
        }
        self.pi_waiters.entry(key).or_default().push(PiWaiter {
            logical,
            deadline_ns,
        });
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// `FUTEX_UNLOCK_PI(uaddr)`: entrega ao próximo waiter (FIFO) ou zera.
    fn futex_unlock_pi(
        &mut self,
        thread_id: GuestThreadId,
        key: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        let word = match self.read_futex_word(key, memory) {
            Ok(w) => w,
            Err(e) => return err(e),
        };
        if word == 0 {
            return err(EINVAL);
        }
        if word & FUTEX_TID_MASK != logical as u32 {
            return err(EPERM);
        }
        let next = self.pi_waiters.get_mut(&key).and_then(|v| {
            if v.is_empty() {
                None
            } else {
                Some(v.remove(0))
            }
        });
        match next {
            Some(w) => {
                let more = self
                    .pi_waiters
                    .get(&key)
                    .map(|v| !v.is_empty())
                    .unwrap_or(false);
                let nw = (w.logical as u32) | if more { FUTEX_WAITERS } else { 0 };
                if !self.write_futex_word(key, nw, memory) {
                    return err(EFAULT);
                }
                self.wake_with_x0(w.logical, 0);
                ok(0)
            }
            None => {
                if !self.write_futex_word(key, 0, memory) {
                    return err(EFAULT);
                }
                ok(0)
            }
        }
    }

    /// `FUTEX_TRYLOCK_PI(uaddr)`: não bloqueia.
    fn futex_trylock_pi(
        &mut self,
        thread_id: GuestThreadId,
        key: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        let word = match self.read_futex_word(key, memory) {
            Ok(w) => w,
            Err(e) => return err(e),
        };
        if word & FUTEX_TID_MASK == logical as u32 && word != 0 {
            return err(EDEADLK);
        }
        if word == 0 {
            if !self.write_futex_word(key, logical as u32, memory) {
                return err(EFAULT);
            }
            return ok(0);
        }
        if word & FUTEX_OWNER_DIED != 0 {
            let waiters = self
                .pi_waiters
                .get(&key)
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            let nw = (logical as u32) | if waiters { FUTEX_WAITERS } else { 0 };
            if !self.write_futex_word(key, nw, memory) {
                return err(EFAULT);
            }
            return err(EOWNERDEAD);
        }
        err(EAGAIN)
    }

    /// `set_robust_list(head, len)`: registra a cabeça por tid lógico.
    fn set_robust_list(&mut self, thread_id: GuestThreadId, a: [u64; 6]) -> SyscallDisposition {
        if a[1] != 24 {
            return err(EINVAL);
        }
        let logical = self.logical_tid(thread_id);
        self.robust_heads.insert(logical, a[0]);
        ok(0)
    }

    /// `get_robust_list(pid, head_ptr, len_ptr)`: só o próprio processo.
    fn get_robust_list(
        &self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        if a[0] != 0 && a[0] != self.pid as u64 {
            return err(ESRCH);
        }
        let logical = self.logical_tid(thread_id);
        let head = self.robust_heads.get(&logical).copied().unwrap_or(0);
        if a[1] != 0 && write_guest(memory, a[1], &head.to_le_bytes()).is_err() {
            return err(EFAULT);
        }
        if a[2] != 0 && write_guest(memory, a[2], &24u64.to_le_bytes()).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    /// Morte de uma thread: marca `FUTEX_OWNER_DIED` nas palavras PI que ela
    /// possuía na sua robust list (transferindo ao próximo waiter, que recebe
    /// `-EOWNERDEAD`) e limpa a thread das listas de espera.
    fn handle_thread_exit_robust(&mut self, logical: u64, memory: &mut GuestMemory) {
        for list in self.futex_waiters.values_mut() {
            list.retain(|w| w.logical != logical);
        }
        self.futex_waiters.retain(|_, v| !v.is_empty());
        for list in self.pi_waiters.values_mut() {
            list.retain(|w| w.logical != logical);
        }
        self.pi_waiters.retain(|_, v| !v.is_empty());
        let Some(head) = self.robust_heads.remove(&logical) else {
            return;
        };
        if head == 0 {
            return;
        }
        let read_ptr = |addr: u64, memory: &GuestMemory| -> Option<u64> {
            let mut b = [0u8; 8];
            read_guest(memory, untag(addr), &mut b).ok()?;
            Some(u64::from_le_bytes(b))
        };
        let futex_offset = {
            let mut b = [0u8; 8];
            if read_guest(memory, untag(head + 8), &mut b).is_err() {
                0i64
            } else {
                i64::from_le_bytes(b)
            }
        };
        let process = |entry: u64, kself: &mut Self, memory: &mut GuestMemory| {
            let addr = entry.wrapping_add(futex_offset as u64);
            let key = untag(addr);
            let Ok(word) = Self::read_futex_word(kself, key, memory) else {
                return;
            };
            if word & FUTEX_TID_MASK != logical as u32 {
                return;
            }
            if let Some(list) = kself.pi_waiters.get_mut(&key) {
                if !list.is_empty() {
                    let w = list.remove(0);
                    let more = !list.is_empty();
                    let nw = (w.logical as u32) | if more { FUTEX_WAITERS } else { 0 };
                    let _ = Self::write_futex_word(kself, key, nw, memory);
                    kself.wake_with_x0(w.logical, -(EOWNERDEAD as i64));
                    return;
                }
            }
            let _ = Self::write_futex_word(kself, key, word | FUTEX_OWNER_DIED, memory);
        };
        if let Some(pending) = read_ptr(head + 16, memory) {
            if pending != 0 {
                process(pending, self, memory);
            }
        }
        let mut entry = read_ptr(head, memory).unwrap_or(0);
        for _ in 0..1024 {
            if entry == 0 || entry == head {
                break;
            }
            let next = read_ptr(entry, memory).unwrap_or(0);
            process(entry, self, memory);
            entry = next;
        }
    }

    fn futex(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (uaddr, op, val, timeout_ptr) = (a[0], a[1], a[2], a[3]);
        let key = untag(uaddr);
        let cmd = op & 0x7f;
        match cmd {
            0 | 9 => {
                // FUTEX_WAIT (timeout relativo) / FUTEX_WAIT_BITSET (absoluto;
                // FUTEX_CLOCK_REALTIME escolhe o relógio, senão monotônico).
                let mut cur = [0u8; 4];
                if read_guest(memory, key, &mut cur).is_err() {
                    return err(EFAULT);
                }
                if u32::from_le_bytes(cur) != val as u32 {
                    return err(EAGAIN);
                }
                let bitset = if cmd == 9 {
                    let b = a[5] as u32;
                    if b == 0 {
                        return err(EINVAL);
                    }
                    b
                } else {
                    FUTEX_BITSET_MATCH_ANY
                };
                let now = self.now_ns();
                let deadline_ns = if timeout_ptr == 0 {
                    None
                } else {
                    let mut ts = [0u8; 16];
                    if read_guest(memory, untag(timeout_ptr), &mut ts).is_err() {
                        return err(EFAULT);
                    }
                    let sec = i64::from_le_bytes(ts[0..8].try_into().unwrap());
                    let nsec = i64::from_le_bytes(ts[8..16].try_into().unwrap());
                    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                        return err(EINVAL);
                    }
                    let ns = (sec as u64)
                        .saturating_mul(1_000_000_000)
                        .saturating_add(nsec as u64);
                    let dl = if cmd == 9 {
                        if op & FUTEX_CLOCK_REALTIME != 0 {
                            ns.saturating_sub(REALTIME_BASE_SECS * 1_000_000_000)
                        } else {
                            ns
                        }
                    } else {
                        now.saturating_add(ns)
                    };
                    if dl <= now {
                        return err(ETIMEDOUT);
                    }
                    Some(dl)
                };
                let logical = self.logical_tid(thread_id);
                self.futex_waiters
                    .entry(key)
                    .or_default()
                    .push(FutexWaiter {
                        logical,
                        deadline_ns,
                        bitset,
                    });
                SyscallDisposition::Block {
                    token: PendingOpId::from_raw(logical),
                }
            }
            1 | 10 => {
                // FUTEX_WAKE / FUTEX_WAKE_BITSET
                let bitset = if cmd == 10 {
                    let b = a[5] as u32;
                    if b == 0 {
                        FUTEX_BITSET_MATCH_ANY
                    } else {
                        b
                    }
                } else {
                    FUTEX_BITSET_MATCH_ANY
                };
                let n = self.wake_futex(key, val.min(4096) as usize, bitset);
                ok(n as u64)
            }
            6 => self.futex_lock_pi(thread_id, key, op, a[3], memory),
            7 => self.futex_unlock_pi(thread_id, key, memory),
            8 => self.futex_trylock_pi(thread_id, key, memory),
            3 | 11 => {
                // FUTEX_REQUEUE(val=a[2] acorda, val2=a[3] move) /
                // FUTEX_WAIT_REQUEUE_PI: acorda `val` waiters da origem e
                // move até `val2` para o destino (a[4]); o destino de PI vai
                // para a fila PI, o de REQUEUE para a fila normal.
                let (nr_wake, nr_requeue) = (a[2].min(4096) as usize, a[3].min(4096) as usize);
                let dst = untag(a[4]);
                let (woken_list, moved) = match self.futex_waiters.get_mut(&key) {
                    Some(list) => {
                        let take = nr_wake.min(list.len());
                        let drained: Vec<FutexWaiter> = list.drain(..take).collect();
                        let n = nr_requeue.min(list.len());
                        let moved: Vec<FutexWaiter> = list.drain(..n).collect();
                        (drained, moved)
                    }
                    None => (Vec::new(), Vec::new()),
                };
                let mut total = 0usize;
                for w in &woken_list {
                    self.wake_with_x0(w.logical, 0);
                    total += 1;
                }
                for w in moved {
                    if cmd == 11 {
                        self.pi_waiters.entry(dst).or_default().push(PiWaiter {
                            logical: w.logical,
                            deadline_ns: w.deadline_ns,
                        });
                    } else {
                        self.futex_waiters
                            .entry(dst)
                            .or_default()
                            .push(FutexWaiter {
                                logical: w.logical,
                                deadline_ns: w.deadline_ns,
                                bitset: FUTEX_BITSET_MATCH_ANY,
                            });
                    }
                    total += 1;
                }
                if self
                    .futex_waiters
                    .get(&key)
                    .map(|v| v.is_empty())
                    .unwrap_or(false)
                {
                    self.futex_waiters.remove(&key);
                }
                ok(total as u64)
            }
            _ => err(ENOSYS),
        }
    }

    /// `clock_gettime(clockid, timespec*)`: relógio monotônico do kernel;
    /// `CLOCK_REALTIME`/`REALTIME_COARSE` somam a época base.
    fn clock_gettime(
        &self,
        clockid: u64,
        addr: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let now = self.now_ns();
        let ns = match clockid {
            0 | 5 => now.saturating_add(REALTIME_BASE_SECS * 1_000_000_000),
            _ => now,
        };
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
        out[8..16].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
        if write_guest(memory, addr, &out).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    fn gettimeofday(&self, tv: u64, tz: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        let ns = self
            .now_ns()
            .saturating_add(REALTIME_BASE_SECS * 1_000_000_000);
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
        out[8..16].copy_from_slice(&((ns % 1_000_000_000) / 1000).to_le_bytes());
        if tv != 0 && write_guest(memory, tv, &out).is_err() {
            return err(EFAULT);
        }
        if tz != 0 && write_guest(memory, tz, &[0u8; 8]).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    /// Lê um `timespec` do guest: `(sec, nsec)` em ns.
    fn read_timespec_ns(memory: &GuestMemory, addr: u64) -> Result<u64, u64> {
        let mut ts = [0u8; 16];
        if read_guest(memory, untag(addr), &mut ts).is_err() {
            return Err(EFAULT);
        }
        let sec = i64::from_le_bytes(ts[0..8].try_into().unwrap());
        let nsec = i64::from_le_bytes(ts[8..16].try_into().unwrap());
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            return Err(EINVAL);
        }
        Ok((sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec as u64))
    }

    /// `nanosleep(req, rem)`: não dorme de verdade — adianta o relógio virtual.
    fn nanosleep(&mut self, req: u64, rem: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        let ns = match Self::read_timespec_ns(memory, req) {
            Ok(ns) => ns,
            Err(e) => return err(e),
        };
        self.virtual_offset_ns = self.virtual_offset_ns.saturating_add(ns);
        if rem != 0 {
            let _ = write_guest(memory, rem, &[0u8; 16]);
        }
        ok(0)
    }

    /// `clock_nanosleep(clockid, flags, req, rem)`: TIMER_ABSTIME(1) espera
    /// até o instante absoluto; senão relativo. Adianta o relógio virtual.
    fn clock_nanosleep(
        &mut self,
        clockid: u64,
        flags: u64,
        req: u64,
        rem: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let ns = match Self::read_timespec_ns(memory, req) {
            Ok(ns) => ns,
            Err(e) => return err(e),
        };
        let target = if flags & 1 != 0 {
            let now_clock = match clockid {
                0 | 5 => self
                    .now_ns()
                    .saturating_add(REALTIME_BASE_SECS * 1_000_000_000),
                _ => self.now_ns(),
            };
            ns.saturating_sub(now_clock)
        } else {
            ns
        };
        self.virtual_offset_ns = self.virtual_offset_ns.saturating_add(target);
        if rem != 0 {
            let _ = write_guest(memory, rem, &[0u8; 16]);
        }
        ok(0)
    }

    fn clone_thread(
        &mut self,
        thread_id: GuestThreadId,
        context: &GuestCpuContext,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        // ABI do clone no arm64 (ver __bionic_clone.S do bionic):
        // x0=flags, x1=stack, x2=parent_tidptr, x3=tls, x4=child_tidptr.
        let (flags, stack, parent_tidptr, tls, child_tidptr) = (a[0], a[1], a[2], a[3], a[4]);
        const CLONE_THREAD: u64 = 0x0001_0000;
        const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
        const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
        const CLONE_SETTLS: u64 = 0x0008_0000;
        const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
        let is_thread = flags & CLONE_THREAD != 0;
        if is_thread && stack == 0 {
            return err(ENOSYS);
        }
        let logical = self.next_tid;
        self.next_tid += 1;
        let mut child = context.clone();
        child.set_x0(0);
        // Fork-like: stack==0 herda o SP do pai (o filho ganha um snapshot
        // COW próprio do espaço de endereços; ver `if !is_thread` abaixo).
        child.sp = if stack != 0 { stack } else { context.sp };
        if flags & CLONE_SETTLS != 0 {
            child.tpidr_el0 = tls;
        }
        if flags & CLONE_PARENT_SETTID != 0 && parent_tidptr != 0 {
            let _ = write_guest(memory, parent_tidptr, &(logical as u32).to_le_bytes());
        }
        if flags & CLONE_CHILD_SETTID != 0 && child_tidptr != 0 {
            let _ = write_guest(memory, child_tidptr, &(logical as u32).to_le_bytes());
        }
        if flags & CLONE_CHILD_CLEARTID != 0 && child_tidptr != 0 {
            self.clear_child_tid.insert(logical, child_tidptr);
        }
        let caller = self.logical_tid(thread_id);
        let parent_pid = self.pid_of(caller);
        if !is_thread {
            // Snapshot COW do espaco do pai neste instante (copia por pagina).
            self.fork_snapshots.insert(logical, memory.snapshot());
            // Tabela de fds do filho: duplica cada fd (mesmas descrições
            // abertas: offset compartilhado de arquivo host, refs de
            // pipe/socket incremented) preservando FD_CLOEXEC.
            let mut cloned: Vec<(u64, OpenFile)> = Vec::new();
            for (&fd, of) in &self.files {
                if let Ok(c) = of.try_clone() {
                    cloned.push((fd, c));
                }
            }
            for (_, of) in &cloned {
                self.note_dup(of);
            }
            let child_files: BTreeMap<u64, OpenFile> = cloned.into_iter().collect();
            self.proc_fd_tables.insert(
                logical,
                FdTable {
                    files: child_files,
                    next_fd: self.next_fd,
                    cwd: self.cwd.clone(),
                    umask: self.umask,
                    rlimits: self.rlimits.clone(),
                },
            );
            if let Some(actions) = self.sigactions.get(&parent_pid).cloned() {
                self.sigactions.insert(logical, actions);
            }
            if let Some(cmd) = self.proc_cmdline.get(&parent_pid).cloned() {
                self.proc_cmdline.insert(logical, cmd);
            }
            if let Some(exe) = self.proc_exe.get(&parent_pid).cloned() {
                self.proc_exe.insert(logical, exe);
            }
            if let Some(env) = self.proc_environ.get(&parent_pid).cloned() {
                self.proc_environ.insert(logical, env);
            }
            // Filho fork-like: seu tid lógico é o seu pid (líder de processo).
            // Filho herda o layout de VA do pai, com arenas/reservas próprias.
            let parent_mm = self.proc_mm.entry(parent_pid).or_default().clone();
            self.proc_mm.insert(logical, parent_mm);
            self.processes
                .insert(logical, ProcInfo { parent: parent_pid });
            self.thread_pid.insert(logical, logical);
            // Filho herda grupo de processos e sessão do pai.
            let parent_pgid = self.pgid_of(parent_pid);
            let parent_sid = self.sid_of(parent_pid);
            self.proc_pgid.insert(logical, parent_pgid);
            self.proc_sid.insert(logical, parent_sid);
        } else {
            // Thread de qualquer processo pertence ao pid do chamador.
            self.thread_pid.insert(logical, parent_pid);
        }
        self.pending_clones.push(CloneRequest {
            logical_tid: logical,
            context: child,
        });
        ok(logical)
    }

    fn rt_sigaction(&mut self, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (sig, act, oldact) = (a[0], a[1], a[2]);
        if sig == 0 || sig > 64 {
            return err(EINVAL);
        }
        let pid = self.active_pid;
        if oldact != 0 {
            let mut buf = [0u8; 32];
            if let Some(old) = self.proc_sigaction(pid, sig) {
                buf[0..8].copy_from_slice(&old.handler.to_le_bytes());
                buf[8..16].copy_from_slice(&old.flags.to_le_bytes());
                buf[16..24].copy_from_slice(&old.restorer.to_le_bytes());
            }
            if write_guest(memory, oldact, &buf).is_err() {
                return err(EFAULT);
            }
        }
        if act != 0 {
            let mut buf = [0u8; 32];
            if read_guest(memory, act, &mut buf).is_err() {
                return err(EFAULT);
            }
            let handler = u64::from_le_bytes(buf[0..8].try_into().unwrap());
            let flags = u64::from_le_bytes(buf[8..16].try_into().unwrap());
            let restorer = u64::from_le_bytes(buf[16..24].try_into().unwrap());
            self.sigactions.entry(pid).or_default().insert(
                sig,
                SigAction {
                    handler,
                    flags,
                    restorer,
                },
            );
        }
        ok(0)
    }

    /// Entrega `sig` à thread `logical` se houver handler e o sinal não
    /// estiver bloqueado pela máscara; se bloqueado, marca pendente. Devolve
    /// `Some(sig)` se entregou (frame na pilha; o dispatcher põe x0=sig para o
    /// handler) ou `None` se ignorado/pendente.
    #[allow(clippy::too_many_arguments)]
    fn sig_deliver(
        &mut self,
        logical: u64,
        sig: u64,
        resume_x0: i64,
        si_code: i32,
        si_errno: i32,
        si_pid: u32,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SigDelivery {
        self.sig_deliver_ext(
            logical, sig, resume_x0, si_code, si_errno, si_pid, context, memory, None,
        )
    }

    /// Como `sig_deliver`, mas com `fault_addr` para faltas síncronas: ignora
    /// a máscara de bloqueio, preserva `x0` no frame e grava `si_addr` no
    /// `siginfo_t` (offset 16, u64).
    #[allow(clippy::too_many_arguments)]
    fn sig_deliver_ext(
        &mut self,
        logical: u64,
        sig: u64,
        resume_x0: i64,
        si_code: i32,
        si_errno: i32,
        si_pid: u32,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
        fault_addr: Option<u64>,
    ) -> SigDelivery {
        if sig == 0 || sig > 64 {
            return SigDelivery::Ignored;
        }
        let bit = 1u64 << (sig - 1);
        let pid = self.pid_of(logical);
        let act = self.proc_sigaction(pid, sig);
        let handler = act.map(|a| a.handler).unwrap_or(0);
        // Job control: SIGSTOP para sempre (não bloqueável); SIGCONT retoma o
        // processo; SIGTSTP/TTIN/TTOU param no default e rodam handler próprio.
        if sig == 19 {
            self.stop_process(pid, sig, memory);
            return SigDelivery::Stop(sig);
        }
        if sig == 18 {
            self.resume_process(pid, memory);
        }
        // SIGKILL(9)/SIGSTOP(19) não podem ser bloqueados.
        let unblockable = sig == 9 || sig == 19;
        let mask = self.sig_masks.get(&logical).copied().unwrap_or(0);
        if !unblockable && fault_addr.is_none() && mask & bit != 0 {
            let e = self.sig_pending.entry(logical).or_insert(0);
            *e |= bit;
            self.sig_pending_info
                .insert((logical, sig), (si_code, si_errno, si_pid));
            self.notify_pollers(memory);
            return SigDelivery::Ignored;
        }
        if matches!(sig, 20..=22) && handler == 0 {
            self.stop_process(pid, sig, memory);
            return SigDelivery::Stop(sig);
        }
        if handler == 1 {
            return SigDelivery::Ignored; // SIG_IGN
        }
        if handler == 0 {
            // SIG_DFL: termina apenas para sinais fatais; os demais ignoram
            // (SIGCONT/SIGSTOP e parada já tratados acima).
            if default_terminates(sig) {
                if self.terminated_by_signal.is_none() {
                    self.terminated_by_signal = Some((logical, sig));
                }
                self.close_fds_on_process_death(logical, memory);
                self.record_process_exit_signaled(logical, sig, memory);
                return SigDelivery::Terminate(sig);
            }
            return SigDelivery::Ignored;
        }
        let act = act.unwrap();
        // SA_ONSTACK: usa o topo da pilha alternativa se o SP atual não estiver nela.
        let mut stack_top = context.sp;
        if act.flags & SA_ONSTACK != 0 {
            if let Some(&(asp, asize, aflags)) = self.sig_altstacks.get(&logical) {
                if aflags & SS_DISABLE == 0
                    && asize > SIG_FRAME_SIZE
                    && (context.sp < asp || context.sp >= asp.saturating_add(asize))
                {
                    stack_top = asp.saturating_add(asize);
                }
            }
        }
        let frame_sp = stack_top.wrapping_sub(SIG_FRAME_SIZE) & !0xF;
        let mut frame = vec![0u8; SIG_FRAME_SIZE as usize];
        frame[0..8].copy_from_slice(&SIG_FRAME_MAGIC.to_le_bytes());
        let mut saved = context.clone();
        if fault_addr.is_none() {
            saved.x[0] = resume_x0 as u64; // retorno da syscall interrompida
        }
        for (i, reg) in saved.x.iter().enumerate() {
            frame[8 + i * 8..16 + i * 8].copy_from_slice(&reg.to_le_bytes());
        }
        frame[256..264].copy_from_slice(&saved.sp.to_le_bytes());
        frame[264..272].copy_from_slice(&saved.pc.to_le_bytes());
        frame[272..276].copy_from_slice(&saved.nzcv.to_le_bytes());
        frame[276..280].copy_from_slice(&saved.fpcr.to_le_bytes());
        frame[280..284].copy_from_slice(&saved.fpsr.to_le_bytes());
        // ucontext_t do bionic/Linux (layout fixo; ver comentário do
        // SIG_UCONTEXT_OFF). O handler pode inspecionar/alterar uc_mcontext
        // (regs/sp/pc/pstate); rt_sigreturn restaura de lá.
        let uco = SIG_UCONTEXT_OFF as usize;
        debug_assert!(uco + SIG_UCONTEXT_SIZE <= frame.len());
        // uc_stack: pilha alternativa registrada (ou SS_DISABLE).
        if let Some(&(asp, asize, _)) = self.sig_altstacks.get(&logical) {
            frame[uco + 16..uco + 24].copy_from_slice(&asp.to_le_bytes());
            frame[uco + 32..uco + 40].copy_from_slice(&asize.to_le_bytes());
        } else {
            frame[uco + 24..uco + 28].copy_from_slice(&SS_DISABLE.to_le_bytes());
        }
        // uc_sigmask (máscara atual da thread).
        let cur_mask = self.sig_masks.get(&logical).copied().unwrap_or(0);
        frame[uco + 40..uco + 48].copy_from_slice(&cur_mask.to_le_bytes());
        // uc_mcontext.
        let mc = uco + SIG_UCONTEXT_MCONTEXT;
        frame[mc..mc + 8].copy_from_slice(&fault_addr.unwrap_or(0).to_le_bytes());
        for (i, reg) in saved.x.iter().enumerate() {
            let off = mc + 8 + i * 8;
            frame[off..off + 8].copy_from_slice(&reg.to_le_bytes());
        }
        frame[mc + 256..mc + 264].copy_from_slice(&saved.sp.to_le_bytes());
        frame[mc + 264..mc + 272].copy_from_slice(&saved.pc.to_le_bytes());
        frame[mc + 272..mc + 280].copy_from_slice(&(saved.nzcv as u64).to_le_bytes());
        // __reserved: registro fpsimd_context (fpsr/fpcr + v0..v31) + terminador.
        let res = mc + 288;
        frame[res..res + 4].copy_from_slice(&FPSIMD_MAGIC.to_le_bytes());
        frame[res + 4..res + 8].copy_from_slice(&FPSIMD_CONTEXT_SIZE.to_le_bytes());
        frame[res + 8..res + 12].copy_from_slice(&saved.fpsr.to_le_bytes());
        frame[res + 12..res + 16].copy_from_slice(&saved.fpcr.to_le_bytes());
        for (i, vreg) in saved.v.iter().enumerate() {
            let off = res + 16 + i * 16;
            frame[off..off + 16].copy_from_slice(&vreg.to_le_bytes());
        }
        if write_guest(memory, frame_sp, &frame).is_err() {
            return SigDelivery::Ignored;
        }
        if act.flags & 0x4 != 0 {
            // Handler SA_SIGINFO: siginfo enfileirado (sigqueue) tem
            // precedência; senão sintetiza da origem (pendente ou imediata).
            if let Some(info) = self.take_queued_siginfo(logical, sig) {
                let _ = write_guest(memory, frame_sp + 0x180, &info);
                self.sig_pending_info.remove(&(logical, sig));
            } else {
                let (code, errno_, pid) = self
                    .sig_pending_info
                    .remove(&(logical, sig))
                    .unwrap_or((si_code, si_errno, si_pid));
                let mut info = [0u8; 128];
                info[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
                info[4..8].copy_from_slice(&errno_.to_le_bytes());
                info[8..12].copy_from_slice(&code.to_le_bytes());
                info[16..20].copy_from_slice(&pid.to_le_bytes());
                if let Some(addr) = fault_addr {
                    info[16..24].copy_from_slice(&addr.to_le_bytes());
                }
                let _ = write_guest(memory, frame_sp + 0x180, &info);
            }
        } else {
            self.sig_pending_info.remove(&(logical, sig));
        }
        // No arm64 LP64 o bionic não preenche sa_restorer: o kernel supre o
        // restorer padrão: mov x8, #139 (__NR_rt_sigreturn) ; svc #0 ; nop.
        let restorer = if act.restorer != 0 {
            act.restorer
        } else {
            const DEFAULT_RESTORER: u64 = 0x7FFF_0000;
            if !memory.is_mapped(DEFAULT_RESTORER) {
                let _ = memory.map_zeroed(DEFAULT_RESTORER, PAGE_SIZE, PageProtection::ALL);
                let code = [0xD280_1168u32, 0xD400_0001, 0xD503_201F];
                for (i, insn) in code.iter().enumerate() {
                    let _ =
                        memory.write_bytes(DEFAULT_RESTORER + (i as u64) * 4, &insn.to_le_bytes());
                }
                let _ = memory.protect(DEFAULT_RESTORER, PAGE_SIZE, PageProtection::READ_EXEC);
            }
            DEFAULT_RESTORER
        };
        let sa_siginfo = act.flags & 0x4 != 0;
        context.sp = frame_sp;
        context.pc = act.handler;
        context.x[30] = restorer;
        context.x[1] = if sa_siginfo { frame_sp + 0x180 } else { 0 };
        context.x[2] = if sa_siginfo {
            frame_sp + SIG_UCONTEXT_OFF
        } else {
            0
        };
        if fault_addr.is_some() {
            // Falta síncrona: o handler recebe o nº do sinal em x0 (o
            // dispatcher não passa por `SyscallDisposition::Complete`).
            context.x[0] = sig;
        }
        SigDelivery::Frame(sig)
    }

    /// SIGPIPE de uma escrita sem leitor: entrega ao handler (a escrita
    /// retorna -EPIPE via rt_sigreturn), termina no DFL fatal, ou só -EPIPE.
    fn sigpipe_or_epipe(
        &mut self,
        thread_id: GuestThreadId,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        match self.sig_deliver(
            logical,
            13,
            -(EPIPE as i64),
            0x80,
            EPIPE as i32,
            0,
            context,
            memory,
        ) {
            SigDelivery::Frame(sig) => ok(sig),
            SigDelivery::Terminate(sig) => SyscallDisposition::Exit {
                code: 128 + sig as i32,
            },
            SigDelivery::Ignored | SigDelivery::Stop(_) => err(EPIPE),
        }
    }

    /// Entrega para a thread `tid` (lógico): a corrente entrega de forma
    /// síncrona; outra thread recebe sinal pendente + wake (ou é parada/
    /// retomada imediatamente em job control).
    fn deliver_to_tid(
        &mut self,
        thread_id: GuestThreadId,
        tid: u64,
        sig: u64,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        if sig > 64 {
            return err(EINVAL);
        }
        let logical = self.logical_tid(thread_id);
        let caller_pid = self.pid_of(logical) as u32;
        if tid == 0 || tid == logical {
            match self.sig_deliver(logical, sig, 0, -6, 0, caller_pid, context, memory) {
                SigDelivery::Frame(s) => ok(s),
                SigDelivery::Terminate(s) => SyscallDisposition::Exit {
                    code: 128 + s as i32,
                },
                SigDelivery::Ignored | SigDelivery::Stop(_) => ok(0),
            }
        } else {
            self.send_pending_signal(tid, sig, -6, caller_pid, memory)
        }
    }

    /// Enfileira um sinal para outra thread (pendente + wake para o driver
    /// entregar), aplicando antes o job control remoto (SIGSTOP/SIGCONT/...).
    fn send_pending_signal(
        &mut self,
        target: u64,
        sig: u64,
        si_code: i32,
        si_pid: u32,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        if sig == 0 || sig > 64 {
            return ok(0);
        }
        let bit = 1u64 << (sig - 1);
        let target_pid = self.pid_of(target);
        let target_mask = self.sig_masks.get(&target).copied().unwrap_or(0);
        if sig == 19 {
            self.stop_process(target_pid, sig, memory);
            return ok(0);
        }
        if matches!(sig, 20..=22) {
            let handler = self
                .proc_sigaction(target_pid, sig)
                .map(|a| a.handler)
                .unwrap_or(0);
            if handler == 0 && target_mask & bit == 0 {
                self.stop_process(target_pid, sig, memory);
                return ok(0);
            }
        }
        if sig == 18 {
            self.resume_process(target_pid, memory);
            let handler = self
                .proc_sigaction(target_pid, 18)
                .map(|a| a.handler)
                .unwrap_or(0);
            if handler <= 1 && target_mask & bit == 0 {
                return ok(0);
            }
        }
        let e = self.sig_pending.entry(target).or_insert(0);
        *e |= bit;
        self.sig_pending_info
            .insert((target, sig), (si_code, 0, si_pid));
        let real = self.real_of_logical(target);
        if !self.wake_requests.contains(&real) {
            self.wake_requests.push(real);
        }
        self.notify_pollers(memory);
        ok(0)
    }

    /// Tenta entregar um sinal pendente desbloqueado da thread `thread_id`:
    /// monta o frame de sinal no `context` e devolve `Some(sig)` (o driver
    /// deve pôr `x0 = sig` para o handler). `None` se não há pendente
    /// entregável (ou o sinal foi ignorado por SIG_DFL/SIG_IGN).
    pub fn try_deliver_pending(
        &mut self,
        thread_id: GuestThreadId,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> Option<SigDelivery> {
        let logical = self.logical_tid(thread_id);
        let pend = self.sig_pending.get(&logical).copied().unwrap_or(0);
        let mask = self.sig_masks.get(&logical).copied().unwrap_or(0);
        let ready = pend & !mask;
        if ready == 0 {
            return None;
        }
        // Interrompeu um `rt_sigsuspend`: entrega com a máscara nova ativa e
        // restaura a máscara anterior em seguida (a antiga costuma bloquear o
        // sinal que interrompeu).
        let suspend_old = self.sig_suspend_old.remove(&logical);
        let sig = ready.trailing_zeros() as u64 + 1;
        {
            let e = self.sig_pending.entry(logical).or_insert(0);
            *e &= !(1u64 << (sig - 1));
        }
        let res = self.sig_deliver(
            logical,
            sig,
            0,
            0,
            0,
            self.pid_of(logical) as u32,
            context,
            memory,
        );
        if let Some(old) = suspend_old {
            self.sig_masks.insert(logical, old);
        }
        match res {
            SigDelivery::Ignored => None,
            other => Some(other),
        }
    }

    fn take_queued_siginfo(&mut self, logical: u64, sig: u64) -> Option<Vec<u8>> {
        self.sig_queued.remove(&(logical, sig))
    }

    /// Preenche `siginfo_t` (128 bytes) no guest: si_signo, si_errno=0,
    /// si_code e o restante zerado. Se houver siginfo enfileirado por
    /// rt_sigqueueinfo para (tid, sinal), usa-o integralmente.
    fn write_siginfo(
        &mut self,
        memory: &mut GuestMemory,
        logical: u64,
        info_ptr: u64,
        sig: u64,
        code: i32,
    ) -> bool {
        let mut buf = self.take_queued_siginfo(logical, sig).unwrap_or_else(|| {
            let (c, errno_, pid) = self.sig_pending_info.remove(&(logical, sig)).unwrap_or((
                code,
                0,
                self.pid_of(logical) as u32,
            ));
            let mut b = vec![0u8; 128];
            b[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
            b[4..8].copy_from_slice(&errno_.to_le_bytes());
            b[8..12].copy_from_slice(&c.to_le_bytes());
            b[16..20].copy_from_slice(&pid.to_le_bytes());
            b
        });
        if buf.len() < 128 {
            buf.resize(128, 0);
        }
        if info_ptr == 0 {
            return true;
        }
        write_guest(memory, untag(info_ptr), &buf).is_ok()
    }

    /// Serve um `rt_sigtimedwait` bloqueado da thread se já houver sinal
    /// pendente dentro do `set`: devolve `Some(sig)` (o driver põe x0 = sig)
    /// preenchendo o `siginfo_t`, ou `Some(-EFAULT)`; `None` se nada pendente.
    pub fn try_wake_sigwait(
        &mut self,
        thread_id: GuestThreadId,
        memory: &mut GuestMemory,
    ) -> Option<i64> {
        let logical = self.logical_tid(thread_id);
        let Some(pos) = self
            .sigwait_waiters
            .iter()
            .position(|w| w.logical == logical)
        else {
            return self.serve_signalfd_waiter(logical);
        };
        let set = self.sigwait_waiters[pos].set;
        let info_ptr = self.sigwait_waiters[pos].info_ptr;
        let pend = self.sig_pending.get(&logical).copied().unwrap_or(0) & set;
        if pend == 0 {
            return None;
        }
        let sig = pend.trailing_zeros() as u64 + 1;
        {
            let e = self.sig_pending.entry(logical).or_insert(0);
            *e &= !(1u64 << (sig - 1));
        }
        self.sigwait_waiters.swap_remove(pos);
        if !self.write_siginfo(memory, logical, info_ptr, sig, 0) {
            return Some(-(EFAULT as i64));
        }
        Some(sig as i64)
    }

    /// `rt_sigtimedwait(set, info, timeout, sigsetsize)`: espera um sinal do
    /// conjunto (pendente ou futuro). Timeout expira com `-EAGAIN`.
    fn rt_sigtimedwait(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (set_ptr, info_ptr, tmo_ptr, sigsetsize) = (a[0], a[1], a[2], a[3]);
        if sigsetsize != 8 {
            return err(EINVAL);
        }
        if set_ptr == 0 {
            return err(EFAULT);
        }
        let mut sb = [0u8; 8];
        if read_guest(memory, untag(set_ptr), &mut sb).is_err() {
            return err(EFAULT);
        }
        let set = u64::from_le_bytes(sb);
        if set & ((1u64 << 8) | (1u64 << 18)) != 0 {
            return err(EINVAL); // SIGKILL/SIGSTOP não podem ser esperados
        }
        let logical = self.logical_tid(thread_id);
        let pend = self.sig_pending.get(&logical).copied().unwrap_or(0) & set;
        if pend != 0 {
            let sig = pend.trailing_zeros() as u64 + 1;
            {
                let e = self.sig_pending.entry(logical).or_insert(0);
                *e &= !(1u64 << (sig - 1));
            }
            if !self.write_siginfo(memory, logical, info_ptr, sig, 0) {
                return err(EFAULT);
            }
            return ok(sig);
        }
        let now = self.now_ns();
        let deadline_ns = if tmo_ptr == 0 {
            None
        } else {
            let ns = match Self::read_timespec_ns(memory, tmo_ptr) {
                Ok(ns) => ns,
                Err(e) => return err(e),
            };
            if ns == 0 {
                return err(EAGAIN);
            }
            Some(now.saturating_add(ns))
        };
        self.sigwait_waiters.push(SigWaitWaiter {
            logical,
            set,
            info_ptr,
            deadline_ns,
        });
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// `rt_sigsuspend(mask, sigsetsize)`: troca a máscara e suspende até um
    /// sinal ser entregue (a máscara anterior é restaurada na entrega).
    fn rt_sigsuspend(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (set_ptr, sigsetsize) = (a[0], a[1]);
        if sigsetsize != 8 {
            return err(EINVAL);
        }
        if set_ptr == 0 {
            return err(EFAULT);
        }
        let mut sb = [0u8; 8];
        if read_guest(memory, untag(set_ptr), &mut sb).is_err() {
            return err(EFAULT);
        }
        let new = u64::from_le_bytes(sb) & !((1u64 << 8) | (1u64 << 18));
        let logical = self.logical_tid(thread_id);
        let old = self.sig_masks.get(&logical).copied().unwrap_or(0);
        self.sig_masks.insert(logical, new);
        let pend = self.sig_pending.get(&logical).copied().unwrap_or(0) & !new;
        if pend != 0 {
            let sig = pend.trailing_zeros() as u64 + 1;
            {
                let e = self.sig_pending.entry(logical).or_insert(0);
                *e &= !(1u64 << (sig - 1));
            }
            // Entrega com a máscara nova ativa; restaura a antiga em seguida
            // (o handler já roda com a máscara anterior).
            let delivered = self.sig_deliver(
                logical,
                sig,
                0,
                0,
                0,
                self.pid_of(logical) as u32,
                context,
                memory,
            );
            self.sig_masks.insert(logical, old);
            match delivered {
                SigDelivery::Frame(s) => return ok(s),
                SigDelivery::Terminate(s) => {
                    return SyscallDisposition::Exit {
                        code: 128 + s as i32,
                    }
                }
                SigDelivery::Ignored | SigDelivery::Stop(_) => {}
            }
            return err(EINTR);
        }
        self.sig_suspend_old.insert(logical, old);
        SyscallDisposition::Block {
            token: PendingOpId::from_raw(logical),
        }
    }

    /// `rt_sigqueueinfo(pid, sig, info)` / `rt_tgsigqueueinfo(tgid, tid, sig,
    /// info)`: enfileira um `siginfo_t` (ex.: `SI_QUEUE` + `si_value`) para o
    /// alvo; entrega pendente/imediata como `kill`/`tkill` (só o próprio pid).
    #[allow(clippy::too_many_arguments)]
    fn sigqueueinfo(
        &mut self,
        thread_id: GuestThreadId,
        target_tid: u64,
        pid_check: Option<u64>,
        sig: u64,
        info_ptr: u64,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        if sig > 64 {
            return err(EINVAL);
        }
        if let Some(pid) = pid_check {
            if pid > 0 && pid != self.pid as u64 {
                return err(ESRCH);
            }
        }
        if sig == 0 {
            return ok(0);
        }
        let logical = self.logical_tid(thread_id);
        let target = if target_tid == 0 { logical } else { target_tid };
        if info_ptr != 0 {
            let mut buf = vec![0u8; 128];
            if read_guest(memory, untag(info_ptr), &mut buf).is_err() {
                return err(EFAULT);
            }
            self.sig_queued.insert((target, sig), buf);
        }
        if target == logical {
            match self.sig_deliver(
                logical,
                sig,
                0,
                0,
                0,
                self.pid_of(logical) as u32,
                context,
                memory,
            ) {
                SigDelivery::Frame(s) => ok(s),
                SigDelivery::Terminate(s) => SyscallDisposition::Exit {
                    code: 128 + s as i32,
                },
                SigDelivery::Ignored | SigDelivery::Stop(_) => ok(0),
            }
        } else {
            let e = self.sig_pending.entry(target).or_insert(0);
            *e |= 1u64 << (sig - 1);
            let caller_pid = self.pid_of(logical) as u32;
            self.sig_pending_info
                .insert((target, sig), (-1, 0, caller_pid));
            let real = self
                .logical_to_real
                .get(&target)
                .copied()
                .unwrap_or_else(|| GuestThreadId::from_raw(target));
            if !self.wake_requests.contains(&real) {
                self.wake_requests.push(real);
            }
            self.notify_pollers(memory);
            ok(0)
        }
    }

    /// `tgkill(tgid, tid, sig)`.
    fn tgkill(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        self.deliver_to_tid(thread_id, a[1], a[2], context, memory)
    }

    /// `tkill(tid, sig)`.
    fn tkill(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        self.deliver_to_tid(thread_id, a[0], a[1], context, memory)
    }

    /// `setpgid(pid, pgid)`: muda o grupo de processos do próprio processo ou
    /// de um filho (mesma sessão). `pid`/`pgid` 0 usam o chamador/o próprio
    /// alvo. Líder de sessão não pode trocar de grupo.
    fn setpgid(&mut self, thread_id: GuestThreadId, a: [u64; 6]) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        let caller_pid = self.pid_of(logical);
        let pid = (a[0] as u32 as i32) as i64;
        let pg = (a[1] as u32 as i32) as i64;
        let target = if pid == 0 {
            caller_pid
        } else if pid > 0 {
            pid as u64
        } else {
            return err(ESRCH);
        };
        if !self.live_pids().contains(&target) {
            return err(ESRCH);
        }
        if target != caller_pid {
            let is_child = self
                .processes
                .get(&target)
                .is_some_and(|i| i.parent == caller_pid);
            if !is_child {
                return err(EPERM);
            }
        }
        if pg < 0 {
            return err(EINVAL);
        }
        if self.sid_of(target) == target {
            return err(EPERM); // líder de sessão
        }
        let new_pg = if pg == 0 { target } else { pg as u64 };
        if new_pg != target {
            let target_sid = self.sid_of(target);
            let exists = self
                .live_pids()
                .iter()
                .any(|&p| self.pgid_of(p) == new_pg && self.sid_of(p) == target_sid);
            if !exists {
                return err(EPERM);
            }
        }
        self.proc_pgid.insert(target, new_pg);
        ok(0)
    }

    /// `getpgid(pid)`: grupo de processos do pid (0 = chamador).
    fn getpgid(&self, thread_id: GuestThreadId, a: [u64; 6]) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        let caller_pid = self.pid_of(logical);
        let pid = (a[0] as u32 as i32) as i64;
        let target = if pid == 0 {
            caller_pid
        } else if pid > 0 {
            pid as u64
        } else {
            return err(ESRCH);
        };
        if !self.live_pids().contains(&target) {
            return err(ESRCH);
        }
        ok(self.pgid_of(target))
    }

    /// `getsid(pid)`: sessão do pid (0 = chamador).
    fn getsid(&self, thread_id: GuestThreadId, a: [u64; 6]) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        let caller_pid = self.pid_of(logical);
        let pid = (a[0] as u32 as i32) as i64;
        let target = if pid == 0 {
            caller_pid
        } else if pid > 0 {
            pid as u64
        } else {
            return err(ESRCH);
        };
        if !self.live_pids().contains(&target) {
            return err(ESRCH);
        }
        ok(self.sid_of(target))
    }

    /// `setsid()`: cria nova sessão/grupo com id do processo. Um processo que
    /// já lidera a própria sessão recebe EPERM (o processo raiz do driver pode
    /// chamar setsid uma vez, mantendo compatibilidade com o probe misc).
    fn setsid(&mut self, thread_id: GuestThreadId) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        let pid = self.pid_of(logical);
        if self.proc_sid.get(&pid) == Some(&pid) {
            return err(EPERM);
        }
        self.proc_pgid.insert(pid, pid);
        self.proc_sid.insert(pid, pid);
        ok(pid)
    }

    /// `kill(pid, sig)`: pid > 0 processo; 0 grupo do chamador; -1 demais
    /// processos; < -1 grupo `-pid`. Entrega ao líder (ou local se o chamador
    /// é o líder) e devolve ESRCH se nenhum alvo existe.
    fn kill(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let pid = a[0] as i32;
        let sig = a[1];
        if sig > 64 {
            return err(EINVAL);
        }
        let logical = self.logical_tid(thread_id);
        let caller_pid = self.pid_of(logical);
        let caller_pgid = self.pgid_of(caller_pid);
        let live = self.live_pids();
        let targets: Vec<u64> = if pid > 0 {
            let t = pid as u64;
            if !live.contains(&t) {
                return err(ESRCH);
            }
            vec![t]
        } else if pid == 0 {
            live.iter()
                .copied()
                .filter(|&p| self.pgid_of(p) == caller_pgid)
                .collect()
        } else if pid == -1 {
            live.iter().copied().filter(|&p| p != caller_pid).collect()
        } else {
            let pg = (pid as i64).unsigned_abs();
            live.iter()
                .copied()
                .filter(|&p| self.pgid_of(p) == pg)
                .collect()
        };
        if targets.is_empty() {
            return err(ESRCH);
        }
        if sig == 0 {
            return ok(0);
        }
        let mut result: Option<SyscallDisposition> = None;
        for target_pid in targets {
            let leader = target_pid;
            if target_pid == caller_pid && logical == leader {
                let d = match self.sig_deliver(
                    logical,
                    sig,
                    0,
                    0,
                    0,
                    caller_pid as u32,
                    context,
                    memory,
                ) {
                    SigDelivery::Frame(s) => ok(s),
                    SigDelivery::Terminate(s) => SyscallDisposition::Exit {
                        code: 128 + s as i32,
                    },
                    SigDelivery::Ignored | SigDelivery::Stop(_) => ok(0),
                };
                if result.is_none() || matches!(d, SyscallDisposition::Exit { .. }) {
                    result = Some(d);
                }
            } else {
                let d = self.send_pending_signal(leader, sig, 0, caller_pid as u32, memory);
                if result.is_none() {
                    result = Some(d);
                }
            }
        }
        result.unwrap_or(ok(0))
    }

    /// `rt_sigprocmask(how, set, oldset, sigsetsize)`: máscara por thread;
    /// sinais pendentes que deixam de estar bloqueados são entregues na hora.
    fn rt_sigprocmask(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (how, set_ptr, oldset_ptr, sigsetsize) = (a[0], a[1], a[2], a[3]);
        if sigsetsize != 8 {
            return err(EINVAL);
        }
        let logical = self.logical_tid(thread_id);
        let old = self.sig_masks.get(&logical).copied().unwrap_or(0);
        if oldset_ptr != 0 && write_guest(memory, oldset_ptr, &old.to_le_bytes()).is_err() {
            return err(EFAULT);
        }
        if set_ptr == 0 {
            return ok(0);
        }
        let mut sb = [0u8; 8];
        if read_guest(memory, set_ptr, &mut sb).is_err() {
            return err(EFAULT);
        }
        // SIGKILL(9) e SIGSTOP(19) não podem ser bloqueados.
        let set = u64::from_le_bytes(sb) & !((1u64 << (9 - 1)) | (1u64 << (19 - 1)));
        let new = match how {
            0 => old | set,  // SIG_BLOCK
            1 => old & !set, // SIG_UNBLOCK
            2 => set,        // SIG_SETMASK
            _ => return err(EINVAL),
        };
        self.sig_masks.insert(logical, new);
        loop {
            let pend = self.sig_pending.get(&logical).copied().unwrap_or(0);
            let ready = pend & !new;
            if ready == 0 {
                break;
            }
            let sig = ready.trailing_zeros() as u64 + 1;
            {
                let e = self.sig_pending.entry(logical).or_insert(0);
                *e &= !(1u64 << (sig - 1));
            }
            match self.sig_deliver(
                logical,
                sig,
                0,
                0,
                0,
                self.pid_of(logical) as u32,
                context,
                memory,
            ) {
                SigDelivery::Frame(s) => return ok(s),
                SigDelivery::Terminate(s) => {
                    return SyscallDisposition::Exit {
                        code: 128 + s as i32,
                    }
                }
                SigDelivery::Ignored | SigDelivery::Stop(_) => {}
            }
        }
        ok(0)
    }

    fn rt_sigpending(
        &self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        if a[1] != 8 {
            return err(EINVAL);
        }
        let logical = self.logical_tid(thread_id);
        let pend = self.sig_pending.get(&logical).copied().unwrap_or(0);
        if a[0] != 0 && write_guest(memory, a[0], &pend.to_le_bytes()).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    /// `sigaltstack(ss, old_ss)`: pilha alternativa por thread (24 bytes:
    /// ss_sp u64, ss_flags u32 + pad, ss_size u64).
    fn sigaltstack(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        context: &GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let (ss_ptr, old_ptr) = (a[0], a[1]);
        let logical = self.logical_tid(thread_id);
        let cur = self.sig_altstacks.get(&logical).copied();
        if old_ptr != 0 {
            let mut out = [0u8; 24];
            match cur {
                Some((sp, size, _)) => {
                    out[0..8].copy_from_slice(&sp.to_le_bytes());
                    let flags = if context.sp >= sp && context.sp < sp.saturating_add(size) {
                        SS_ONSTACK
                    } else {
                        0
                    };
                    out[8..12].copy_from_slice(&flags.to_le_bytes());
                    out[16..24].copy_from_slice(&size.to_le_bytes());
                }
                None => {
                    out[8..12].copy_from_slice(&SS_DISABLE.to_le_bytes());
                }
            }
            if write_guest(memory, old_ptr, &out).is_err() {
                return err(EFAULT);
            }
        }
        if ss_ptr != 0 {
            let mut b = [0u8; 24];
            if read_guest(memory, ss_ptr, &mut b).is_err() {
                return err(EFAULT);
            }
            let sp = u64::from_le_bytes(b[0..8].try_into().unwrap());
            let flags = u32::from_le_bytes(b[8..12].try_into().unwrap());
            let size = u64::from_le_bytes(b[16..24].try_into().unwrap());
            if flags & SS_DISABLE != 0 || size == 0 {
                self.sig_altstacks.remove(&logical);
            } else {
                if size < 4096 {
                    return err(ENOMEM);
                }
                self.sig_altstacks.insert(logical, (sp, size, 0));
            }
        }
        ok(0)
    }

    fn rt_sigreturn(
        &mut self,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let frame_sp = context.sp;
        let mut frame = vec![0u8; SIG_FRAME_SIZE as usize];
        if read_guest(memory, frame_sp, &mut frame).is_err() {
            return err(EFAULT);
        }
        if u64::from_le_bytes(frame[0..8].try_into().unwrap()) != SIG_FRAME_MAGIC {
            return err(EINVAL);
        }
        // Restaura do uc_mcontext do ucontext (o handler pode ter alterado
        // regs/sp/pc/pstate para pular uma instrução que faltou etc.).
        // fpcr/fpsr vêm do fpsimd_context em __reserved (ou do frame compacto).
        let mc = SIG_UCONTEXT_OFF as usize + SIG_UCONTEXT_MCONTEXT;
        for (i, reg) in context.x.iter_mut().enumerate() {
            let off = mc + 8 + i * 8;
            *reg = u64::from_le_bytes(frame[off..off + 8].try_into().unwrap());
        }
        context.sp = u64::from_le_bytes(frame[mc + 256..mc + 264].try_into().unwrap());
        context.pc = u64::from_le_bytes(frame[mc + 264..mc + 272].try_into().unwrap());
        context.nzcv = u64::from_le_bytes(frame[mc + 272..mc + 280].try_into().unwrap()) as u32;
        let res = mc + 288;
        if u32::from_le_bytes(frame[res..res + 4].try_into().unwrap()) == FPSIMD_MAGIC {
            context.fpsr = u32::from_le_bytes(frame[res + 8..res + 12].try_into().unwrap());
            context.fpcr = u32::from_le_bytes(frame[res + 12..res + 16].try_into().unwrap());
            for (i, vreg) in context.v.iter_mut().enumerate() {
                let off = res + 16 + i * 16;
                *vreg = u128::from_le_bytes(frame[off..off + 16].try_into().unwrap());
            }
        } else {
            context.fpcr = u32::from_le_bytes(frame[276..280].try_into().unwrap());
            context.fpsr = u32::from_le_bytes(frame[280..284].try_into().unwrap());
        }
        // O dispatcher sobrescreve x0 com o return_value: devolve o x0 salvo (0).
        ok(context.x[0])
    }

    fn thread_name(&self, logical: u64) -> String {
        self.thread_names
            .get(&logical)
            .cloned()
            .unwrap_or_else(|| "probe".to_string())
    }

    fn property_file(&self, path: &str) -> Option<Vec<u8>> {
        synthetic_property_file_with(path, &self.properties)
    }

    /// Processa uma mensagem `prop_msg` (128 B) do protocolo antigo do
    /// `/dev/socket/property_service`: `[type u32=1][name 32B NUL][value 92B NUL]`.
    fn handle_property_service_message(&mut self, data: &[u8]) {
        if data.len() < 128 {
            return;
        }
        let ty = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if ty != 1 {
            return;
        }
        let name_raw = &data[4..36];
        let name_end = name_raw.iter().position(|&c| c == 0).unwrap_or(32);
        let value_raw = &data[36..128];
        let value_end = value_raw.iter().position(|&c| c == 0).unwrap_or(92);
        let name = String::from_utf8_lossy(&name_raw[..name_end]).into_owned();
        let value = String::from_utf8_lossy(&value_raw[..value_end]).into_owned();
        if name.is_empty() {
            return;
        }
        let has_prop_maps = self.proc_mm.values().any(|m| !m.prop_maps.is_empty());
        let old_area = if has_prop_maps {
            synthetic_property_file_with(SYNTH_PROP_CONTEXT_PATH, &self.properties)
        } else {
            None
        };
        if let Some(slot) = self.properties.iter_mut().find(|(n, _)| *n == name) {
            slot.1 = value;
        } else {
            self.properties.push((name, value));
        }
        if let Some(old_area) = old_area {
            let Some(new_area) =
                synthetic_property_file_with(SYNTH_PROP_CONTEXT_PATH, &self.properties)
            else {
                return;
            };
            if old_area.len() != new_area.len() {
                return;
            }
            let mut patches: Vec<(u64, u64, Vec<u8>)> = Vec::new();
            for (&pid, mm) in &self.proc_mm {
                for map in &mm.prop_maps {
                    let patch_len = map
                        .len
                        .min(old_area.len() as u64)
                        .min(new_area.len() as u64);
                    let mut off = 0u64;
                    while off < patch_len {
                        let take = PAGE_SIZE.min(patch_len - off) as usize;
                        let start = off as usize;
                        if old_area[start..start + take] != new_area[start..start + take] {
                            patches.push((
                                pid,
                                map.addr + off,
                                new_area[start..start + take].to_vec(),
                            ));
                        }
                        off += take as u64;
                    }
                }
            }
            // Aplica a todos os processos que têm a área mapeada (inclusive
            // o atual e irmãos/filhos), via escritas forçadas por thread.
            for (pid, addr, bytes) in patches {
                for logical in self.logical_threads_of_pid(pid) {
                    self.queue_forced_write(logical, addr, &bytes);
                }
            }
        }
    }

    fn proc_sigaction(&self, pid: u64, sig: u64) -> Option<SigAction> {
        self.sigactions.get(&pid).and_then(|m| m.get(&sig)).copied()
    }

    fn proc_cmdline_for(&self, pid: u64) -> Vec<u8> {
        self.proc_cmdline
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| b"/system/bin/probe\0".to_vec())
    }

    fn proc_exe_for(&self, pid: u64) -> String {
        self.proc_exe
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| "/system/bin/linker64".to_string())
    }

    fn proc_ppid(&self, pid: u64) -> u64 {
        if pid == self.pid as u64 {
            1
        } else {
            self.processes.get(&pid).map(|i| i.parent).unwrap_or(1)
        }
    }

    /// Diretórios sintéticos de `/proc` (`/proc`, `/proc/self`,
    /// `/proc/self/fd`, `/proc/self/task`) p/ `opendir`/`getdents64`.
    fn synthetic_proc_dir(&self, path: &str) -> Option<Vec<(String, u8)>> {
        let mut entries: Vec<(String, u8)> =
            vec![(".".to_string(), DT_DIR), ("..".to_string(), DT_DIR)];
        match path {
            "/proc" => {
                entries.push(("self".to_string(), DT_LNK));
                entries.push(("thread-self".to_string(), DT_LNK));
            }
            "/proc/self" | "/proc/thread-self" => {
                for name in [
                    "cmdline", "comm", "environ", "exe", "fd", "limits", "maps", "stat", "statm",
                    "status", "task",
                ] {
                    entries.push((name.to_string(), DT_REG));
                }
            }
            "/proc/self/fd" | "/proc/thread-self/fd" => {
                let mut fds: Vec<u64> = vec![0, 1, 2];
                fds.extend(self.files.keys().copied());
                fds.sort_unstable();
                fds.dedup();
                for fd in fds {
                    entries.push((fd.to_string(), DT_LNK));
                }
            }
            "/proc/self/task" | "/proc/thread-self/task" => {
                let mut tids = self.logical_threads_of_pid(self.active_pid);
                tids.sort_unstable();
                tids.dedup();
                for tid in tids {
                    entries.push((tid.to_string(), DT_DIR));
                }
            }
            _ => return None,
        }
        Some(entries)
    }

    /// Arquivos sintéticos de `/proc/self` (e `/proc/self/task/<tid>`).
    fn synthetic_proc_file(&self, path: &str, memory: &GuestMemory) -> Option<Vec<u8>> {
        let pid = self.active_pid;
        match path {
            "/proc/self/maps" => {
                let names = self
                    .proc_mm
                    .get(&pid)
                    .map(|m| m.map_names.as_slice())
                    .unwrap_or(&[]);
                Some(build_proc_maps(memory, names).into_bytes())
            }
            "/proc/self/cmdline" => Some(self.proc_cmdline_for(pid)),
            "/proc/self/status" => Some(self.build_proc_status(pid, memory).into_bytes()),
            "/proc/self/stat" => Some(self.build_proc_stat(pid, memory).into_bytes()),
            "/proc/self/statm" => Some(self.build_proc_statm(memory).into_bytes()),
            "/proc/self/limits" => Some(PROC_LIMITS.as_bytes().to_vec()),
            "/proc/self/environ" => Some(self.proc_environ.get(&pid).cloned().unwrap_or_default()),
            "/proc/self/comm" | "/proc/thread-self/comm" => {
                Some(format!("{}\n", self.thread_name(pid)).into_bytes())
            }
            _ => {
                let rest = path.strip_prefix("/proc/self/task/")?;
                let mut it = rest.splitn(2, '/');
                let tid: u64 = it.next()?.parse().ok()?;
                match it.next()? {
                    "comm" => Some(format!("{}\n", self.thread_name(tid)).into_bytes()),
                    "stat" => Some(self.build_proc_stat(tid, memory).into_bytes()),
                    "status" => Some(
                        self.build_proc_status(self.pid_of(tid), memory)
                            .into_bytes(),
                    ),
                    _ => None,
                }
            }
        }
    }

    fn build_proc_status(&self, pid: u64, memory: &GuestMemory) -> String {
        let threads = self.logical_threads_of_pid(pid).len();
        let ppid = self.proc_ppid(pid);
        let bytes = memory.mapped_bytes();
        let vsize_kb = bytes / 1024;
        let rss_kb = bytes / 1024;
        let data_kb = bytes / 2048;
        format!(
            "Name:\t{name}\nUmask:\t0022\nState:\tR (running)\nTgid:\t{pid}\nNgid:\t0\nPid:\t{pid}\nPPid:\t1\nTracerPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nFDSize:\t64\nGroups:\t0 \nVmSize:\t{vsize_kb} kB\nVmRSS:\t{rss_kb} kB\nVmData:\t{data_kb} kB\nVmStk:\t132 kB\nVmExe:\t{vsize_kb} kB\nVmLib:\t0 kB\nVmPTE:\t64 kB\nThreads:\t{threads}\nSigQ:\t0/15447\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\nSigBlk:\t0000000000000000\nSigIgn:\t0000000000000000\nSigCgt:\t0000000000000000\nCapInh:\t0000000000000000\nCapPrm:\t00000000000003ff\nCapEff:\t00000000000003ff\nCapBnd:\t00000000000003ff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\n",
            name = self.thread_name(pid),
            pid = pid,
        )
        .replace("PPid:\t1\n", &format!("PPid:\t{ppid}\n"))
    }

    /// `/proc/<pid>/stat` com os 52 campos do formato Linux.
    fn build_proc_stat(&self, tid: u64, memory: &GuestMemory) -> String {
        let pid = self.pid_of(tid);
        let threads = self.logical_threads_of_pid(pid).len();
        let vsize = memory.mapped_bytes();
        let rss = memory.mapped_pages();
        let name = self.thread_name(tid);
        let mut f: Vec<String> = vec![
            format!("{pid}"),
            format!("({name})"),
            "R".to_string(),
            format!("{}", self.proc_ppid(pid)), // ppid
            format!("{pid}"),                   // pgrp
            format!("{pid}"),                   // session
            "0".to_string(),                    // tty_nr
            "-1".to_string(),                   // tpgid
            "4194304".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "20".to_string(), // priority
            "0".to_string(),  // nice
            format!("{threads}"),
            "0".to_string(), // itrealvalue
            "1".to_string(), // starttime
            format!("{vsize}"),
            format!("{rss}"),
            u64::MAX.to_string(), // rsslim
        ];
        // Campos 25..36 (startcode..cnswap) e 37..51 (exit_signal..exit_code).
        f.resize(36, "0".to_string());
        f.push("17".to_string()); // exit_signal (SIGCHLD)
        f.resize(52, "0".to_string());
        let mut out = f.join(" ");
        out.push('\n');
        out
    }

    fn build_proc_statm(&self, memory: &GuestMemory) -> String {
        let total = memory.mapped_bytes() / PAGE_SIZE;
        let rss = memory.mapped_pages();
        format!("{total} {rss} 0 0 0 0 0\n")
    }

    fn sysinfo(&self, addr: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        // layout arm64 (112 bytes): uptime i64, loads[3], totalram..freeswap
        // (6 u64), procs u16 (+pad), totalhigh, freehigh, mem_unit u32.
        let mut out = [0u8; 112];
        let uptime = (self.now_ns() / 1_000_000_000) as i64;
        out[0..8].copy_from_slice(&uptime.to_le_bytes());
        out[32..40].copy_from_slice(&(4u64 << 30).to_le_bytes()); // totalram
        out[40..48].copy_from_slice(&(2u64 << 30).to_le_bytes()); // freeram
        let procs = (self.logical_to_real.len() + 1) as u16;
        out[80..82].copy_from_slice(&procs.to_le_bytes());
        out[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
        if write_guest(memory, addr, &out).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    fn getrusage(&self, addr: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        if addr == 0 {
            return err(EFAULT);
        }
        if write_guest(memory, addr, &[0u8; 144]).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    fn is_reserved(&self, pid: u64, page: u64) -> bool {
        self.proc_mm.get(&pid).is_some_and(|m| {
            m.reservations
                .iter()
                .any(|(start, len)| page >= *start && page < start.saturating_add(*len))
        })
    }

    fn mmap(&mut self, pid: u64, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (addr, len, prot, flags, fd, offset) = (a[0], a[1], a[2], a[3], a[4], a[5]);
        if len == 0 {
            return err(EINVAL);
        }
        let len = (len + PAGE_MASK) & !PAGE_MASK;
        let protection = PageProtection::new(prot & 1 != 0, prot & 2 != 0, prot & 4 != 0);
        let map_fixed = flags & 0x10 != 0;
        let anon = flags & 0x20 != 0;
        let file_is_prop_area = !anon
            && fd as i64 >= 0
            && self
                .files
                .get(&fd)
                .is_some_and(|of| is_property_context_path(&of.path));
        let map_file = if !anon && fd as i64 >= 0 {
            self.files
                .get(&fd)
                .map(|of| (of.guest_path.to_string_lossy().replace('\\', "/"), offset))
        } else {
            None
        };
        // Reserva grande PROT_NONE (ex.: arena primária do scudo): só anota,
        // sem materializar páginas; `mprotect` materializa sob demanda.
        if !map_fixed && protection == PageProtection::NONE {
            let m = self.proc_mm.entry(pid).or_default();
            let fits_arena = len <= (1 << 34)
                && m.reserve_next
                    .checked_add(len)
                    .is_some_and(|next| next <= RESERVE_LIMIT);
            if fits_arena {
                let base = m.reserve_next;
                m.reserve_next = base + len;
                m.reservations.push((base, len));
                return ok(base);
            }
            // Gigante (ex.: CFI shadow do linker, 128 GiB): anota a reserva
            // inteira mas dá a ela uma janela ativa de HUGE_STRIDE dentro dos
            // 16 GiB cobertos pela page table do JIT.
            if len > (1 << 46) {
                return err(ENOMEM);
            }
            let base = m.huge_next;
            let Some(next) = base.checked_add(HUGE_STRIDE) else {
                return err(ENOMEM);
            };
            if next > RESERVE_LIMIT {
                return err(ENOMEM);
            }
            m.huge_next = next;
            m.reservations.push((base, len));
            return ok(base);
        }
        if len > (1 << 34) {
            return err(EINVAL);
        }
        let target = if map_fixed {
            let base = addr & !PAGE_MASK;
            if base == 0 {
                return err(EINVAL);
            }
            base
        } else {
            let m = self.proc_mm.entry(pid).or_default();
            let base = m.mmap_next;
            let Some(next) = base.checked_add(len) else {
                return err(ENOMEM);
            };
            if next > MMAP_LIMIT {
                return err(ENOMEM);
            }
            m.mmap_next = next;
            base
        };
        if target < 0x1_0000 || target.checked_add(len).is_none_or(|e| e > RESERVE_LIMIT) {
            return err(ENOMEM);
        }
        if map_fixed {
            self.clear_prop_maps_range(pid, target, target.saturating_add(len));
            self.clear_map_names_range(pid, target, target.saturating_add(len));
        }
        // MAP_FIXED substitui páginas existentes no intervalo.
        let mut page = target;
        while page < target + len {
            if memory.is_mapped(page) {
                let _ = memory.unmap(page, PAGE_SIZE);
            }
            page += PAGE_SIZE;
        }
        if !anon && fd as i64 >= 0 {
            let shared_state = if flags & 1 != 0 {
                match self.files.get(&fd).map(|of| &of.data) {
                    Some(FileData::Memfd { state }) => Some(state.clone()),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(state) = &shared_state {
                let st = state.borrow();
                if st.seals & F_SEAL_WRITE != 0
                    || (st.seals & F_SEAL_FUTURE_WRITE != 0 && protection.write)
                {
                    return err(EPERM);
                }
            }
            if let Some(state) = &shared_state {
                // MAP_SHARED de memfd: as páginas do mapeamento são as
                // mesmas páginas físicas do estado do memfd (coerência viva).
                if offset & PAGE_MASK != 0 {
                    return err(EINVAL);
                }
                let pages = state.borrow_mut().mmap_pages(offset, len);
                if let Err(e) = memory.map_shared_pages(target, len, protection, &pages) {
                    return match e {
                        hyperbridge_memory::MemoryError::AlreadyMapped { .. } => err(ENOMEM),
                        _ => err(EINVAL),
                    };
                }
                if let Some((path, off)) = map_file {
                    self.proc_mm
                        .entry(pid)
                        .or_default()
                        .map_names
                        .push(MapName {
                            addr: target,
                            len,
                            offset: off,
                            path,
                        });
                }
                return ok(target);
            }
            let Some(of) = self.files.get_mut(&fd) else {
                return err(EBADF);
            };
            if let Err(e) = memory.map_zeroed(target, len, protection) {
                return match e {
                    hyperbridge_memory::MemoryError::AlreadyMapped { .. } => err(ENOMEM),
                    _ => err(EINVAL),
                };
            }
            if protection != PageProtection::ALL {
                let _ = memory.protect(target, len, PageProtection::ALL);
            }
            let mut buf = vec![0u8; 64 * 1024];
            let mut done = 0usize;
            let total = len as usize;
            let mut pos = offset;
            while done < total {
                let want = (total - done).min(buf.len());
                match of.read_into(Some(pos), &mut buf[..want]) {
                    Ok(0) => break,
                    Ok(n) => {
                        if write_guest(memory, target + done as u64, &buf[..n]).is_err() {
                            break;
                        }
                        done += n;
                        pos += n as u64;
                    }
                    Err(_) => break,
                }
            }
            let _ = memory.protect(target, len, protection);
            if file_is_prop_area {
                self.proc_mm
                    .entry(pid)
                    .or_default()
                    .prop_maps
                    .push(PropMap { addr: target, len });
            }
            if let Some((path, off)) = map_file {
                self.proc_mm
                    .entry(pid)
                    .or_default()
                    .map_names
                    .push(MapName {
                        addr: target,
                        len,
                        offset: off,
                        path,
                    });
            }
            return ok(target);
        }
        if let Err(e) = memory.map_zeroed(target, len, protection) {
            return match e {
                hyperbridge_memory::MemoryError::AlreadyMapped { .. } => err(ENOMEM),
                _ => err(EINVAL),
            };
        }
        ok(target)
    }

    fn clear_map_names_range(&mut self, pid: u64, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let Some(m) = self.proc_mm.get_mut(&pid) else {
            return;
        };
        let maps = std::mem::take(&mut m.map_names);
        let mut kept = Vec::new();
        for map in maps {
            let mend = map.addr.saturating_add(map.len);
            if mend <= start || map.addr >= end {
                kept.push(map);
                continue;
            }
            if map.addr < start {
                kept.push(MapName {
                    addr: map.addr,
                    len: start - map.addr,
                    offset: map.offset,
                    path: map.path.clone(),
                });
            }
            if mend > end {
                kept.push(MapName {
                    addr: end,
                    len: mend - end,
                    offset: map.offset + (end - map.addr),
                    path: map.path,
                });
            }
        }
        m.map_names = kept;
    }

    /// Remove/recorta os mapeamentos da área de propriedades em `[start, end)`.
    fn clear_prop_maps_range(&mut self, pid: u64, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let Some(m) = self.proc_mm.get_mut(&pid) else {
            return;
        };
        let maps = std::mem::take(&mut m.prop_maps);
        let mut kept = Vec::new();
        for map in maps {
            let mend = map.addr.saturating_add(map.len);
            if mend <= start || map.addr >= end {
                kept.push(map);
                continue;
            }
            if map.addr < start {
                kept.push(PropMap {
                    addr: map.addr,
                    len: start - map.addr,
                });
            }
            if mend > end {
                kept.push(PropMap {
                    addr: end,
                    len: mend - end,
                });
            }
        }
        m.prop_maps = kept;
    }

    fn munmap(
        &mut self,
        pid: u64,
        addr: u64,
        len: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        if addr & PAGE_MASK != 0 || len == 0 {
            return err(EINVAL);
        }
        let len = (len + PAGE_MASK) & !PAGE_MASK;
        let first = addr & !PAGE_MASK;
        let end = first.saturating_add(len);
        self.clear_prop_maps_range(pid, first, end);
        self.clear_map_names_range(pid, first, end);
        if memory.unmap(first, len).is_err() {
            return err(EINVAL);
        }
        // Remove/recorta reservas que se sobrepõem a [first, end).
        let m = self.proc_mm.entry(pid).or_default();
        let mut kept = Vec::new();
        for (rs, rl) in m.reservations.drain(..) {
            let re = rs.saturating_add(rl);
            if re <= first || rs >= end {
                kept.push((rs, rl));
            } else {
                if first > rs {
                    kept.push((rs, first - rs));
                }
                if end < re {
                    kept.push((end, re - end));
                }
            }
        }
        m.reservations = kept;
        ok(0)
    }

    fn mprotect(
        &mut self,
        pid: u64,
        addr: u64,
        len: u64,
        prot: u64,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        if addr & PAGE_MASK != 0 {
            return err(EINVAL);
        }
        if len == 0 {
            return ok(0);
        }
        let len = (len + PAGE_MASK) & !PAGE_MASK;
        let end = addr.saturating_add(len);
        let protection = PageProtection::new(prot & 1 != 0, prot & 2 != 0, prot & 4 != 0);
        let mut cursor = addr;
        while cursor < end {
            if memory.protection(cursor).is_some() {
                // Run de páginas já mapeadas recebe a nova proteção de uma vez.
                let run_start = cursor;
                while cursor < end && memory.protection(cursor).is_some() {
                    cursor += PAGE_SIZE;
                }
                if memory
                    .protect(run_start, cursor - run_start, protection)
                    .is_err()
                {
                    return err(ENOMEM);
                }
            } else if self.is_reserved(pid, cursor) {
                if protection == PageProtection::NONE {
                    // Continua reservada (sem páginas materiais).
                    cursor += PAGE_SIZE;
                    continue;
                }
                // Run de páginas reservadas: materializa com a proteção pedida.
                let run_start = cursor;
                while cursor < end
                    && memory.protection(cursor).is_none()
                    && self.is_reserved(pid, cursor)
                {
                    cursor += PAGE_SIZE;
                }
                if memory
                    .map_zeroed(run_start, cursor - run_start, protection)
                    .is_err()
                {
                    return err(ENOMEM);
                }
            } else {
                return err(ENOMEM);
            }
        }
        ok(0)
    }

    /// `mremap(old_addr, old_size, new_size, flags, new_addr)` — suporta
    /// `MREMAP_MAYMOVE` (1) e `MREMAP_FIXED` (2): copia páginas materiais e a
    /// proteção, libera a origem quando move. Usado pelo CFI shadow do linker.
    fn mremap(&mut self, pid: u64, a: [u64; 6], memory: &mut GuestMemory) -> SyscallDisposition {
        let (old_addr, old_size, new_size, flags, new_addr) = (a[0], a[1], a[2], a[3], a[4]);
        if old_addr & PAGE_MASK != 0 || old_size == 0 || new_size == 0 {
            return err(EINVAL);
        }
        let old_addr = old_addr & !PAGE_MASK;
        let old_len = (old_size + PAGE_MASK) & !PAGE_MASK;
        let new_len = (new_size + PAGE_MASK) & !PAGE_MASK;
        let may_move = flags & 1 != 0;
        let fixed = flags & 2 != 0;
        let dest = if fixed {
            if new_addr == 0 || new_addr & PAGE_MASK != 0 {
                return err(EINVAL);
            }
            new_addr
        } else if new_len <= old_len || !may_move {
            old_addr
        } else {
            let m = self.proc_mm.entry(pid).or_default();
            let base = m.mmap_next;
            let Some(next) = base.checked_add(new_len) else {
                return err(ENOMEM);
            };
            if next > MMAP_LIMIT {
                return err(ENOMEM);
            }
            m.mmap_next = next;
            base
        };
        if dest == old_addr && new_len <= old_len {
            return ok(dest);
        }
        // Lê páginas materiais antigas (conteúdo + proteção, preservando a
        // identidade das páginas MAP_SHARED).
        let mut pages: Vec<(u64, PageProtection, Option<SharedPage>, Vec<u8>)> = Vec::new();
        let mut last_prot = PageProtection::READ_WRITE;
        let mut cursor = old_addr;
        let old_end = old_addr.saturating_add(old_len);
        while cursor < old_end {
            if let Some(prot) = memory.protection(cursor) {
                if let Some(shared) = memory.shared_page_handle(cursor) {
                    pages.push((cursor - old_addr, prot, Some(shared), Vec::new()));
                } else {
                    let mut buf = vec![0u8; PAGE_SIZE as usize];
                    let _ = read_guest(memory, cursor, &mut buf);
                    pages.push((cursor - old_addr, prot, None, buf));
                }
                last_prot = prot;
            }
            cursor += PAGE_SIZE;
        }
        // Libera o destino e copia.
        let mut p = dest;
        let dest_end = dest.saturating_add(new_len);
        while p < dest_end {
            if memory.is_mapped(p) {
                let _ = memory.unmap(p, PAGE_SIZE);
            }
            p += PAGE_SIZE;
        }
        for (off, prot, shared, buf) in &pages {
            if *off >= new_len {
                continue;
            }
            let target = dest + off;
            if let Some(shared) = shared {
                if memory
                    .map_shared_pages(target, PAGE_SIZE, *prot, std::slice::from_ref(shared))
                    .is_err()
                {
                    return err(ENOMEM);
                }
                continue;
            }
            // Mapeia com ALL para copiar o conteúdo (o write_guest exige
            // WRITE) e só então aplica a proteção original da página.
            if memory
                .map_zeroed(target, PAGE_SIZE, PageProtection::ALL)
                .is_err()
            {
                return err(ENOMEM);
            }
            let _ = write_guest(memory, target, buf);
            let _ = memory.protect(target, PAGE_SIZE, *prot);
        }
        // Extensão além do tamanho antigo: páginas zeradas com a última proteção.
        let mut ext = old_len.min(new_len);
        while ext < new_len {
            let target = dest + ext;
            if memory.map_zeroed(target, PAGE_SIZE, last_prot).is_err() {
                return err(ENOMEM);
            }
            ext += PAGE_SIZE;
        }
        if dest != old_addr {
            let _ = memory.unmap(old_addr, old_len);
        }
        // Atualiza os mapeamentos da área de propriedades para o novo endereço.
        let old_end = old_addr.saturating_add(old_len);
        let dest_end = dest.saturating_add(new_len);
        let m = self.proc_mm.entry(pid).or_default();
        let maps = std::mem::take(&mut m.prop_maps);
        let mut kept = Vec::new();
        for map in maps {
            let mend = map.addr.saturating_add(map.len);
            if dest == old_addr || mend <= old_addr || map.addr >= old_end {
                kept.push(map);
                continue;
            }
            let lo = map.addr.max(old_addr);
            let hi = mend.min(old_end);
            let new_lo = dest + (lo - old_addr);
            let new_hi = (new_lo + (hi - lo)).min(dest_end);
            if new_hi > new_lo {
                kept.push(PropMap {
                    addr: new_lo,
                    len: new_hi - new_lo,
                });
            }
        }
        m.prop_maps = kept;
        // Atualiza os nomes de mapeamentos de arquivo para o novo endereço.
        let maps = std::mem::take(&mut m.map_names);
        let mut kept = Vec::new();
        for map in maps {
            let mend = map.addr.saturating_add(map.len);
            if mend <= old_addr || map.addr >= old_end || dest == old_addr {
                kept.push(map);
                continue;
            }
            let lo = map.addr.max(old_addr);
            let hi = mend.min(old_end);
            let new_lo = dest + (lo - old_addr);
            let new_hi = (new_lo + (hi - lo)).min(dest_end);
            if new_hi > new_lo {
                kept.push(MapName {
                    addr: new_lo,
                    len: new_hi - new_lo,
                    offset: map.offset + (lo - map.addr),
                    path: map.path,
                });
            }
        }
        m.map_names = kept;
        ok(dest)
    }

    fn prctl(
        &mut self,
        thread_id: GuestThreadId,
        a: [u64; 6],
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let logical = self.logical_tid(thread_id);
        match a[0] {
            15 => {
                // PR_SET_NAME: nome de thread (até 15 bytes).
                if let Some(mut name) = read_c_string(memory, a[1], 16) {
                    if !name.is_empty() {
                        while !name.is_char_boundary(name.len().min(15)) {
                            name.pop();
                        }
                        name.truncate(15);
                        self.thread_names.insert(logical, name);
                    }
                }
                ok(0)
            }
            16 => {
                // PR_GET_NAME: nome da thread atual em buffer de 16 bytes.
                let name = self.thread_name(logical);
                let mut buf = [0u8; 16];
                let n = name.len().min(15);
                buf[..n].copy_from_slice(&name.as_bytes()[..n]);
                if write_guest(memory, a[1], &buf).is_err() {
                    return err(EFAULT);
                }
                ok(0)
            }
            _ => ok(0),
        }
    }

    fn handle(
        &mut self,
        thread_id: GuestThreadId,
        request: SyscallRequest,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let pid = self.pid_of(self.logical_tid(thread_id));
        self.activate_process(pid);
        self.handle_inner(thread_id, request, context, memory)
    }

    fn handle_inner(
        &mut self,
        thread_id: GuestThreadId,
        request: SyscallRequest,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let a = request.args;
        // Processo dono da thread: arenas de mm são por processo.
        let pid = self.pid_of(self.logical_tid(thread_id));
        if self.trace_calls {
            self.call_log.push((request.number, a));
        }
        match request.number {
            NR_WRITE => self.write(thread_id, a[0], a[1], a[2], context, memory),
            NR_WRITEV => self.writev(thread_id, a[0], a[1], a[2], context, memory),
            NR_READ => self.read_common(thread_id, a[0], a[1], a[2], None, memory),
            NR_PREAD64 => self.read_common(thread_id, a[0], a[1], a[2], Some(a[3]), memory),
            NR_PWRITE64 => self.pwrite64(a, memory),
            NR_SENDFILE => self.sendfile(thread_id, a, context, memory),
            NR_SPLICE => self.splice(thread_id, a, context, memory),
            NR_VMSPLICE => self.vmsplice(thread_id, a[0], a, memory),
            NR_TEE => self.tee(thread_id, a, memory),
            NR_PIPE2 => self.pipe2(a, memory),
            NR_EVENTFD2 => self.eventfd2(a, memory),
            NR_SIGNALFD4 => self.signalfd4(a, memory),
            NR_TIMERFD_CREATE => self.timerfd_create(a),
            NR_TIMERFD_SETTIME => self.timerfd_settime(a, memory),
            NR_TIMERFD_GETTIME => self.timerfd_gettime(a, memory),
            NR_PPOLL => self.ppoll(thread_id, a, memory),
            NR_EPOLL_CREATE1 => self.epoll_create1(a[0]),
            NR_EPOLL_CTL => self.epoll_ctl(a[0], a[1], a[2], a[3], memory),
            NR_EPOLL_PWAIT => self.epoll_pwait(thread_id, a, memory),
            NR_OPENAT => self.openat(a[0], a[1], a[2], memory),
            NR_MKDIRAT => self.mkdirat(a, memory),
            NR_UNLINKAT => self.unlinkat(a, memory),
            NR_RENAMEAT => self.renameat(a, 0, memory),
            NR_RENAMEAT2 => self.renameat(a, a[4], memory),
            NR_TRUNCATE => self.truncate_path(a, memory),
            NR_FTRUNCATE => self.ftruncate(a),
            NR_FALLOCATE => self.fallocate(a),
            NR_SYNC_FILE_RANGE => self.sync_file_range(a),
            NR_MEMFD_CREATE => self.memfd_create(a, memory),
            NR_GETCPU => self.getcpu(a, memory),
            NR_RSEQ => self.rseq(a),
            NR_MEMBARRIER => self.membarrier(a),
            NR_FCHMOD => self.fchmod(a),
            NR_FCHMODAT => self.fchmodat(a, memory),
            NR_FSYNC | NR_FDATASYNC => self.fsync_fd(a[0]),
            NR_SYNC => ok(0),
            NR_GETDENTS64 => self.getdents64(a[0], a[1], a[2], memory),
            NR_CLOSE => self.close(a[0], memory),
            NR_FCNTL => self.fcntl(a[0], a[1], a[2]),
            NR_DUP3 => self.dup3(a[0], a[1], a[2]),
            NR_DUP => {
                let n = self.next_fd;
                match self.dup3(a[0], n, 0) {
                    SyscallDisposition::Complete { return_value } if return_value == n => {
                        self.next_fd += 1;
                        ok(n)
                    }
                    other => other,
                }
            }
            NR_LSEEK => self.lseek(a[0], a[1], a[2]),
            NR_FSTAT => self.fstat(a[0], a[1], memory),
            NR_NEWFSTATAT => self.newfstatat(a[0], a[1], a[2], a[3], memory),
            NR_READLINKAT => self.readlinkat(a[0], a[1], a[2], a[3], memory),
            NR_FACCESSAT => self.faccessat(a[0], a[1], memory),
            NR_FSTATFS => {
                if a[0] > 2 && !self.files.contains_key(&a[0]) {
                    return err(EBADF);
                }
                self.statfs_into(a[1], memory)
            }
            NR_STATFS => {
                let Some(path) = read_c_string(memory, a[0], MAX_PATH) else {
                    return err(EFAULT);
                };
                if self.resolve_guest_path(AT_FDCWD, &path).is_none() {
                    return err(ENOENT);
                }
                self.statfs_into(a[1], memory)
            }
            NR_MMAP => self.mmap(pid, a, memory),
            NR_MUNMAP => self.munmap(pid, a[0], a[1], memory),
            NR_MREMAP => self.mremap(pid, a, memory),
            NR_MADVISE => self.madvise(a, memory),
            NR_MSYNC => self.msync(a, memory),
            NR_MLOCK | NR_MUNLOCK => self.mlock(a, memory),
            NR_MLOCKALL | NR_MUNLOCKALL => ok(0),
            NR_MINCORE => self.mincore(a, memory),
            NR_MPROTECT => self.mprotect(pid, a[0], a[1], a[2], memory),
            NR_PRCTL => self.prctl(thread_id, a, memory),
            NR_SYSINFO => self.sysinfo(a[0], memory),
            NR_GETRUSAGE => self.getrusage(a[1], memory),
            NR_RT_SIGPROCMASK => self.rt_sigprocmask(thread_id, a, context, memory),
            NR_RT_SIGPENDING => self.rt_sigpending(thread_id, a, memory),
            NR_RT_SIGTIMEDWAIT => self.rt_sigtimedwait(thread_id, a, memory),
            NR_RT_SIGSUSPEND => self.rt_sigsuspend(thread_id, a, context, memory),
            NR_RT_SIGQUEUEINFO => {
                self.sigqueueinfo(thread_id, 0, Some(a[0]), a[1], a[2], context, memory)
            }
            NR_RT_TGSIGQUEUEINFO => {
                self.sigqueueinfo(thread_id, a[1], Some(a[0]), a[2], a[3], context, memory)
            }
            NR_RT_SIGACTION => self.rt_sigaction(a, memory),
            NR_TGKILL => self.tgkill(thread_id, a, context, memory),
            NR_TKILL => self.tkill(thread_id, a, context, memory),
            NR_KILL => self.kill(thread_id, a, context, memory),
            NR_RT_SIGRETURN => self.rt_sigreturn(context, memory),
            NR_SIGALTSTACK => self.sigaltstack(thread_id, a, context, memory),
            NR_SCHED_GETSCHEDULER => ok(0), // SCHED_OTHER
            NR_SCHED_YIELD => ok(0),        // a fatia já termina no svc (cede a vez)
            NR_SCHED_GETAFFINITY => {
                // Máscara com só a CPU 0 (cpusetsize em a[1], máscara em a[2]).
                if a[2] != 0 {
                    let n = (a[1] as usize).min(8);
                    let mut mask = [0u8; 8];
                    mask[0] = 1;
                    if write_guest(memory, a[2], &mask[..n]).is_err() {
                        return err(EFAULT);
                    }
                }
                ok(0)
            }
            NR_SOCKET => self.socket_syscall(a),
            NR_BIND => self.bind(a, memory),
            NR_LISTEN => self.listen(a),
            NR_CONNECT => self.connect(a, memory),
            NR_ACCEPT => self.accept_impl(thread_id, a[0], a[1], a[2], 0, memory),
            NR_ACCEPT4 => self.accept_impl(thread_id, a[0], a[1], a[2], a[3], memory),
            NR_GETSOCKNAME => self.getsockname(a, memory),
            NR_GETPEERNAME => self.getpeername(a, memory),
            NR_SOCKETPAIR => self.socketpair(a, memory),
            NR_SENDTO => self.sendto(thread_id, a, context, memory),
            NR_RECVFROM => self.recvfrom(thread_id, a, memory),
            NR_SENDMSG => self.sendmsg(thread_id, a, context, memory),
            NR_RECVMSG => self.recvmsg(thread_id, a, memory),
            NR_SETSOCKOPT => ok(0),
            NR_GETSOCKOPT => self.getsockopt(a, memory),
            NR_SHUTDOWN => self.shutdown(a[0], a[1], memory),
            NR_SET_ROBUST_LIST => self.set_robust_list(thread_id, a),
            NR_GET_ROBUST_LIST => self.get_robust_list(thread_id, a, memory),
            NR_CLOCK_GETTIME => self.clock_gettime(a[0], a[1], memory),
            NR_CLOCK_GETRES => {
                // Resolução: 1 ns.
                let mut out = [0u8; 16];
                out[8..16].copy_from_slice(&1u64.to_le_bytes());
                if a[1] != 0 && write_guest(memory, a[1], &out).is_err() {
                    return err(EFAULT);
                }
                ok(0)
            }
            NR_NANOSLEEP => self.nanosleep(a[0], a[1], memory),
            NR_CLOCK_NANOSLEEP => self.clock_nanosleep(a[0], a[1], a[2], a[3], memory),
            NR_GETTIMEOFDAY => self.gettimeofday(a[0], a[1], memory),
            NR_EXIT | NR_EXIT_GROUP => {
                // CLONE_CHILD_CLEARTID: zera o tid do filho e acorda os
                // futex_waiters desse endereço (é assim que pthread_join acorda).
                let logical = self.logical_tid(thread_id);
                // Robust futexes da thread que sai (FUTEX_OWNER_DIED / hand-off).
                self.handle_thread_exit_robust(logical, memory);
                // Saída de líder de processo filho (acorda wait4 do pai).
                if request.number == NR_EXIT_GROUP || self.is_process_leader(logical) {
                    let cpid = self.pid_of(logical);
                    self.close_all_process_fds(cpid, memory);
                }
                self.record_process_exit(logical, a[0] as i32, memory);
                if let Some(addr) = self.clear_child_tid.remove(&logical) {
                    let _ = write_guest(memory, addr, &[0u8; 4]);
                    self.wake_futex(untag(addr), usize::MAX, FUTEX_BITSET_MATCH_ANY);
                }
                SyscallDisposition::Exit { code: a[0] as i32 }
            }
            NR_GETPID => ok(self.pid_of(self.logical_tid(thread_id))),
            NR_GETPPID => {
                let cp = self.pid_of(self.logical_tid(thread_id));
                if cp == self.pid as u64 {
                    ok(1)
                } else {
                    ok(self.processes.get(&cp).map(|i| i.parent).unwrap_or(1))
                }
            }
            NR_WAIT4 => self.wait4(thread_id, a, memory),
            NR_WAITID => self.waitid(thread_id, a, memory),
            NR_EXECVE => self.execve(thread_id, a, context, memory),
            NR_SETPGID => self.setpgid(thread_id, a),
            NR_GETPGID => self.getpgid(thread_id, a),
            NR_GETSID => self.getsid(thread_id, a),
            NR_SETSID => self.setsid(thread_id),
            NR_GETCWD => self.getcwd(a, memory),
            NR_CHDIR => self.chdir(a, memory),
            NR_FCHDIR => ok(0),
            NR_UMASK => self.umask(a[0]),
            NR_GETRLIMIT => self.getrlimit(a, memory),
            NR_SETRLIMIT => self.setrlimit(a, memory),
            NR_PRLIMIT64 => self.prlimit64(a, memory),
            NR_STATX => self.statx(a, memory),
            NR_SCHED_SETSCHEDULER => ok(0),
            NR_SCHED_GETPARAM => {
                if a[1] != 0 && write_guest(memory, a[1], &[0u8; 4]).is_err() {
                    return err(EFAULT);
                }
                ok(0)
            }
            NR_GETTID | NR_SET_TID_ADDRESS => ok(self.logical_tid(thread_id)),
            NR_GETUID | NR_GETEUID => ok(0),
            NR_GETGID | NR_GETEGID => ok(0),
            NR_UNAME => self.uname(a[0], memory),
            NR_GETRANDOM => self.getrandom(a[0], a[1], memory),
            NR_BRK => self.brk(pid, a[0]),
            NR_FUTEX => self.futex(thread_id, a, memory),
            NR_CLONE => self.clone_thread(thread_id, context, a, memory),
            NR_IOCTL => self.ioctl(a, memory),
            _ => {
                self.unsupported.push(request.number);
                err(ENOSYS)
            }
        }
    }
}

impl ExitServices for MinimalKernel {
    fn syscall(
        &mut self,
        thread_id: GuestThreadId,
        request: SyscallRequest,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> Result<SyscallDisposition, HostError> {
        Ok(self.handle(thread_id, request, context, memory))
    }

    fn guest_memory_key(&self, thread_id: GuestThreadId) -> u64 {
        let logical = self.logical_tid(thread_id);
        let pid = self.pid_of(logical);
        if pid == self.pid as u64 {
            0
        } else {
            pid
        }
    }

    fn take_fork_memory(&mut self, pid: u64) -> Option<GuestMemory> {
        self.fork_snapshots.remove(&pid)
    }

    fn take_pending_writes(&mut self, thread_id: GuestThreadId) -> Vec<(u64, Vec<u8>)> {
        let logical = self.logical_tid(thread_id);
        self.pending_writes.remove(&logical).unwrap_or_default()
    }

    fn take_forced_writes(&mut self, thread_id: GuestThreadId) -> Vec<(u64, Vec<u8>)> {
        let logical = self.logical_tid(thread_id);
        self.pending_force_writes
            .remove(&logical)
            .unwrap_or_default()
    }

    fn memory_fault(
        &mut self,
        thread_id: GuestThreadId,
        addr: u64,
        write: bool,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> MemoryFaultAction {
        self.handle_memory_fault(thread_id, addr, write, context, memory)
    }

    fn host_call(
        &mut self,
        _thread_id: GuestThreadId,
        request: HostCallRequest,
        _context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> Result<HostCallDisposition, HostError> {
        match request.id {
            HLE_HOST_LOG => {
                let len = request.args[1].min(MAX_IO_BYTES as u64) as usize;
                let mut data = vec![0u8; len];
                if read_guest(memory, request.args[0], &mut data).is_err() {
                    return Ok(HostCallDisposition::Complete {
                        return_value: EFAULT.wrapping_neg(),
                    });
                }
                self.hle_logs.push(data);
                Ok(HostCallDisposition::Complete {
                    return_value: len as u64,
                })
            }
            other => {
                // HLE desconhecido devolve -ENOSYS em x0 (não derruba a thread).
                self.unsupported_host_calls.push(other);
                Ok(HostCallDisposition::Complete {
                    return_value: ENOSYS.wrapping_neg(),
                })
            }
        }
    }
}

/// Útil para testes: `-errno` como `i64`.
pub fn decode_return(value: u64) -> i64 {
    value as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperbridge_memory::PageProtection;

    fn setup() -> (MinimalKernel, GuestMemory) {
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x1000, 4096, PageProtection::READ_WRITE)
            .unwrap();
        (MinimalKernel::new(), mem)
    }

    fn ctx() -> GuestCpuContext {
        GuestCpuContext::new()
    }

    fn tid(raw: u64) -> GuestThreadId {
        GuestThreadId::from_raw(raw)
    }

    fn ret(d: SyscallDisposition) -> i64 {
        match d {
            SyscallDisposition::Complete { return_value } => decode_return(return_value),
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[test]
    fn write_reads_guest_memory_and_captures_stdout() {
        let (mut k, mut mem) = setup();
        mem.write_bytes(0x1000, b"hello").unwrap();
        let mut c = ctx();
        let req = SyscallRequest::new(NR_WRITE, [1, 0x1000, 5, 0, 0, 0]);
        let d = k.syscall(tid(1), req, &mut c, &mut mem).unwrap();
        assert_eq!(ret(d), 5);
        assert_eq!(k.stdout, b"hello");

        // stderr separado; fd desconhecido -> -EBADF
        let req = SyscallRequest::new(NR_WRITE, [2, 0x1000, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        assert_eq!(k.stderr, b"he");
        let req = SyscallRequest::new(NR_WRITE, [9, 0x1000, 2, 0, 0, 0]);
        let d = k.syscall(tid(1), req, &mut c, &mut mem).unwrap();
        assert_eq!(ret(d), -(EBADF as i64));
    }

    #[test]
    fn hle_host_log_reads_guest_memory_and_unknown_returns_enosys() {
        use hyperbridge_core::HostCallRequest;

        let (mut k, mut mem) = setup();
        mem.write_bytes(0x1000, b"hle-msg").unwrap();
        let mut c = ctx();
        let req = HostCallRequest::new(HLE_HOST_LOG, [0x1000, 7, 0, 0, 0, 0]);
        let d = k.host_call(tid(1), req, &mut c, &mut mem).unwrap();
        assert_eq!(d, HostCallDisposition::Complete { return_value: 7 });
        assert_eq!(k.hle_logs, vec![b"hle-msg".to_vec()]);

        let req = HostCallRequest::new(99, [0; 6]);
        let d = k.host_call(tid(1), req, &mut c, &mut mem).unwrap();
        assert_eq!(
            d,
            HostCallDisposition::Complete {
                return_value: ENOSYS.wrapping_neg()
            }
        );
        assert_eq!(k.unsupported_host_calls, vec![99]);
    }

    #[test]
    fn write_to_unmapped_returns_efault() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        let req = SyscallRequest::new(NR_WRITE, [1, 0x9000, 4, 0, 0, 0]);
        let d = k.syscall(tid(1), req, &mut c, &mut mem).unwrap();
        assert_eq!(ret(d), -(EFAULT as i64));
        assert!(k.stdout.is_empty());
    }

    #[test]
    fn exit_exit_group_and_identity() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        let d = k
            .syscall(
                tid(7),
                SyscallRequest::new(NR_EXIT, [42, 0, 0, 0, 0, 0]),
                &mut c,
                &mut mem,
            )
            .unwrap();
        assert_eq!(d, SyscallDisposition::Exit { code: 42 });
        let d = k
            .syscall(
                tid(7),
                SyscallRequest::new(NR_EXIT_GROUP, [3, 0, 0, 0, 0, 0]),
                &mut c,
                &mut mem,
            )
            .unwrap();
        assert_eq!(d, SyscallDisposition::Exit { code: 3 });
        for (nr, expect) in [
            (NR_GETPID, 1000),
            (NR_GETTID, 7),
            (NR_SET_TID_ADDRESS, 7),
            (NR_GETUID, 0),
            (NR_GETEUID, 0),
        ] {
            let d = k
                .syscall(tid(7), SyscallRequest::new(nr, [0; 6]), &mut c, &mut mem)
                .unwrap();
            assert_eq!(
                d,
                SyscallDisposition::Complete {
                    return_value: expect
                }
            );
        }
    }

    #[test]
    fn uname_getrandom_brk_and_unknown_syscall() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // uname em 0x1000: 6 campos de 65 bytes
        let d = k
            .syscall(
                tid(1),
                SyscallRequest::new(NR_UNAME, [0x1000, 0, 0, 0, 0, 0]),
                &mut c,
                &mut mem,
            )
            .unwrap();
        assert_eq!(d, SyscallDisposition::Complete { return_value: 0 });
        let mut buf = [0u8; 65];
        mem.read_bytes(0x1000, &mut buf).unwrap();
        assert_eq!(&buf[..5], b"Linux");
        mem.read_bytes(0x1000 + 4 * 65, &mut buf).unwrap();
        assert_eq!(&buf[..7], b"aarch64");

        // getrandom preenche e é determinístico
        let d = k
            .syscall(
                tid(1),
                SyscallRequest::new(NR_GETRANDOM, [0x1100, 16, 0, 0, 0, 0]),
                &mut c,
                &mut mem,
            )
            .unwrap();
        assert_eq!(d, SyscallDisposition::Complete { return_value: 16 });
        let mut r1 = [0u8; 16];
        mem.read_bytes(0x1100, &mut r1).unwrap();
        assert_ne!(r1, [0u8; 16]);
        let _ = k
            .syscall(
                tid(1),
                SyscallRequest::new(NR_GETRANDOM, [0x1100, 16, 0, 0, 0, 0]),
                &mut c,
                &mut mem,
            )
            .unwrap();
        let mut r2 = [0u8; 16];
        mem.read_bytes(0x1100, &mut r2).unwrap();
        assert_ne!(r1, r2);

        // brk: 0 consulta; valor válido ajusta; acima do limite mantém
        let d = k
            .syscall(
                tid(1),
                SyscallRequest::new(NR_BRK, [0, 0, 0, 0, 0, 0]),
                &mut c,
                &mut mem,
            )
            .unwrap();
        assert_eq!(d, SyscallDisposition::Complete { return_value: 0 });
        let _ = k
            .syscall(
                tid(1),
                SyscallRequest::new(NR_BRK, [0x2000_0000, 0, 0, 0, 0, 0]),
                &mut c,
                &mut mem,
            )
            .unwrap();
        assert_eq!(k.brk_of(1000), 0x2000_0000);
        let _ = k
            .syscall(
                tid(1),
                SyscallRequest::new(NR_BRK, [0x8000_0000, 0, 0, 0, 0, 0]),
                &mut c,
                &mut mem,
            )
            .unwrap();
        assert_eq!(k.brk_of(1000), 0x2000_0000);

        // syscall desconhecida -> -ENOSYS e registrada
        let d = k
            .syscall(tid(1), SyscallRequest::new(999, [0; 6]), &mut c, &mut mem)
            .unwrap();
        let SyscallDisposition::Complete { return_value } = d else {
            panic!("expected complete");
        };
        assert_eq!(decode_return(return_value), -(ENOSYS as i64));
        assert_eq!(k.unsupported, vec![999]);
    }

    fn temp_sysroot(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("hb-vfs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("system/bin")).unwrap();
        std::fs::write(root.join("system/bin/linker64"), b"ELF-LINKER-DATA").unwrap();
        root
    }

    #[test]
    fn vfs_overlays_override_sysroot_paths_with_longest_prefix() {
        let root = temp_sysroot("overlay-root");
        let donor =
            std::env::temp_dir().join(format!("hb-vfs-overlay-donor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&donor);
        std::fs::create_dir_all(donor.join("lib64")).unwrap();
        std::fs::create_dir_all(donor.join("app/assets")).unwrap();
        std::fs::write(donor.join("lib64/libmain.so"), b"DONOR-LIB").unwrap();
        std::fs::write(donor.join("app/assets/data.bin"), b"ASSET").unwrap();
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x1000, 0x4000, PageProtection::ALL).unwrap();
        let mut k = MinimalKernel::new()
            .with_sysroot(&root)
            .with_overlay("/system/lib64", donor.join("lib64"))
            .with_overlay("/data/app/hb", donor.join("app"));
        let mut c = ctx();

        let mut open_read = |k: &mut MinimalKernel, path: &[u8], out_addr: u64| -> Vec<u8> {
            mem.write_bytes(0x1000, path).unwrap();
            let fd = ret(k
                .syscall(
                    tid(1),
                    SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1000, 0, 0, 0, 0]),
                    &mut c,
                    &mut mem,
                )
                .unwrap());
            assert!(
                fd >= 0,
                "open falhou para {:?}",
                String::from_utf8_lossy(path)
            );
            let n = ret(k
                .syscall(
                    tid(1),
                    SyscallRequest::new(NR_READ, [fd as u64, out_addr, 64, 0, 0, 0]),
                    &mut c,
                    &mut mem,
                )
                .unwrap());
            assert!(n >= 0);
            let mut buf = vec![0u8; n as usize];
            mem.read_bytes(out_addr, &mut buf).unwrap();
            let _ = k.syscall(
                tid(1),
                SyscallRequest::new(NR_CLOSE, [fd as u64, 0, 0, 0, 0, 0]),
                &mut c,
                &mut mem,
            );
            buf
        };

        assert_eq!(
            open_read(&mut k, b"/system/lib64/libmain.so\0", 0x2000),
            b"DONOR-LIB"
        );
        assert_eq!(
            open_read(&mut k, b"/data/app/hb/assets/data.bin\0", 0x2000),
            b"ASSET"
        );
        // Sysroot original continua atendendo caminhos sem overlay.
        assert_eq!(
            open_read(&mut k, b"/system/bin/linker64\0", 0x2000),
            b"ELF-LINKER-DATA"
        );
        // Traversal continua rejeitado mesmo com overlay.
        mem.write_bytes(0x1000, b"/system/lib64/../bin/linker64\0")
            .unwrap();
        assert_eq!(
            ret(k
                .syscall(
                    tid(1),
                    SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1000, 0, 0, 0, 0]),
                    &mut c,
                    &mut mem,
                )
                .unwrap()),
            -(ENOENT as i64)
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&donor);
    }

    #[test]
    fn vfs_openat_read_pread_fstat_readlink_and_errors() {
        let root = temp_sysroot("vfs");
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x1000, 0x3000, PageProtection::ALL).unwrap();
        let mut k = MinimalKernel::new().with_sysroot(&root);
        let mut c = ctx();
        mem.write_bytes(0x1000, b"/system/bin/linker64\0").unwrap();

        // openat O_RDONLY
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1000, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert_eq!(fd, 3);

        // read 4 bytes
        let req = SyscallRequest::new(NR_READ, [fd, 0x2000, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        let mut buf = [0u8; 4];
        mem.read_bytes(0x2000, &mut buf).unwrap();
        assert_eq!(&buf, b"ELF-");

        // pread64 em offset 4 ("LINKER")
        let req = SyscallRequest::new(NR_PREAD64, [fd, 0x2100, 6, 4, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 6);
        let mut buf6 = [0u8; 6];
        mem.read_bytes(0x2100, &mut buf6).unwrap();
        assert_eq!(&buf6, b"LINKER");

        // fstat: tamanho em 0x2200+48, modo regular em +16
        let req = SyscallRequest::new(NR_FSTAT, [fd, 0x2200, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let mut stat = [0u8; STAT_SIZE];
        mem.read_bytes(0x2200, &mut stat).unwrap();
        let size = i64::from_le_bytes(stat[48..56].try_into().unwrap());
        let mode = u32::from_le_bytes(stat[16..20].try_into().unwrap());
        assert_eq!(size, 15);
        assert_eq!(mode & 0o170000, 0o100000);

        // readlinkat /proc/self/exe
        mem.write_bytes(0x2300, b"/proc/self/exe\0").unwrap();
        let req = SyscallRequest::new(NR_READLINKAT, [AT_FDCWD, 0x2300, 0x2400, 64, 0, 0]);
        let n = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as usize;
        let mut link = vec![0u8; n];
        mem.read_bytes(0x2400, &mut link).unwrap();
        assert_eq!(&link, b"/system/bin/linker64");

        // caminho inexistente e traversal -> -ENOENT
        mem.write_bytes(0x2500, b"/system/bin/nope\0").unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x2500, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ENOENT as i64)
        );
        mem.write_bytes(0x2600, b"/../escape\0").unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x2600, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ENOENT as i64)
        );

        // close e close duplicado
        assert_eq!(
            ret(k
                .syscall(
                    tid(1),
                    SyscallRequest::new(NR_CLOSE, [fd, 0, 0, 0, 0, 0]),
                    &mut c,
                    &mut mem
                )
                .unwrap()),
            0
        );
        assert_eq!(
            ret(k
                .syscall(
                    tid(1),
                    SyscallRequest::new(NR_CLOSE, [fd, 0, 0, 0, 0, 0]),
                    &mut c,
                    &mut mem
                )
                .unwrap()),
            -(EBADF as i64)
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mmap_anon_file_backed_mprotect_and_munmap() {
        let root = temp_sysroot("mmap");
        std::fs::write(root.join("system/data.bin"), b"ABCDEFGH").unwrap();
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x1000, 0x1000, PageProtection::ALL).unwrap();
        let mut k = MinimalKernel::new().with_sysroot(&root);
        let mut c = ctx();

        // anon RW: mmap(NULL, 0x2000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
        let req = SyscallRequest::new(NR_MMAP, [0, 0x2000, 3, 0x22, (-1i64) as u64, 0]);
        let addr = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert_eq!(addr, MMAP_START);
        assert_eq!(mem.protection(addr), Some(PageProtection::READ_WRITE));
        mem.write_bytes(addr, b"hi").unwrap();

        // mprotect R-- no primeiro página
        let req = SyscallRequest::new(NR_MPROTECT, [addr, 0x1000, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.protection(addr), Some(PageProtection::READ));
        assert!(mem.write_bytes(addr, b"x").is_err());

        // munmap 0x2000
        let req = SyscallRequest::new(NR_MUNMAP, [addr, 0x2000, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert!(!mem.is_mapped(addr));

        // file-backed: open /system/data.bin -> mmap 8 bytes PROT_READ MAP_PRIVATE
        mem.write_bytes(0x1000, b"/system/data.bin\0").unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1000, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_MMAP, [0, 8, 1, 0x02, fd, 0]);
        let mapped = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let mut got = [0u8; 8];
        mem.read_bytes(mapped, &mut got).unwrap();
        assert_eq!(&got, b"ABCDEFGH");
        assert_eq!(mem.protection(mapped), Some(PageProtection::READ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prot_none_reservation_materializes_on_mprotect_and_mremap_moves() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // Reserva PROT_NONE de 8 GiB (estilo scudo): só anota, sem páginas.
        let req = SyscallRequest::new(NR_MMAP, [0, 0x2_0000_0000, 0, 0x4022, (-1i64) as u64, 0]);
        let base = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert_eq!(base, RESERVE_START);
        assert!(!mem.is_mapped(base));
        assert_eq!(mem.mapped_pages(), 1); // só a página 0x1000 do setup

        // mprotect materializa 2 páginas RW da reserva.
        let req = SyscallRequest::new(NR_MPROTECT, [base, 0x2000, 3, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.protection(base), Some(PageProtection::READ_WRITE));
        mem.write_bytes(base, b"hi").unwrap();

        // mremap FIXED|MAYMOVE para outro endereço livre (dentro do limite de 16 GiB).
        let dest = 0x3_2000_0000u64;
        let req = SyscallRequest::new(NR_MREMAP, [base, 0x2000, 0x2000, 3, dest, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64,
            dest
        );
        assert!(!mem.is_mapped(base));
        assert_eq!(mem.protection(dest), Some(PageProtection::READ_WRITE));
        let mut got = [0u8; 2];
        mem.read_bytes(dest, &mut got).unwrap();
        assert_eq!(&got, b"hi");

        // mprotect em página não mapeada e fora de reserva -> -ENOMEM.
        let req = SyscallRequest::new(NR_MPROTECT, [0x1234_0000, 0x1000, 3, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ENOMEM as i64)
        );
    }

    #[test]
    fn proc_self_maps_reflects_guest_memory_mappings() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        mem.map_zeroed(0x5000, 0x1000, PageProtection::READ_EXEC)
            .unwrap();
        mem.write_bytes(0x1000, b"/proc/self/maps\0").unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1000, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd >= 3);
        let req = SyscallRequest::new(NR_READ, [fd, 0x1100, 0x800, 0, 0, 0]);
        let n = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as usize;
        let mut buf = vec![0u8; n];
        mem.read_bytes(0x1100, &mut buf).unwrap();
        let maps = String::from_utf8(buf).unwrap();
        assert!(maps.contains("rw-p"), "{maps}");
        assert!(maps.contains("r-xp"), "{maps}");
        assert!(maps.contains("00001000-00002000"), "{maps}");

        // lseek(0) e relê o mesmo conteúdo (arquivo em memória).
        let req = SyscallRequest::new(NR_LSEEK, [fd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_READ, [fd, 0x1100, 0x800, 0, 0, 0]);
        let n2 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as usize;
        assert_eq!(n2, n);

        // fstat do arquivo sintético: tamanho = tamanho do mapa.
        let req = SyscallRequest::new(NR_FSTAT, [fd, 0x1F00, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert!(mem.read_u64(0x1F00 + 48).unwrap() >= n as u64);
    }

    #[test]
    fn clone_and_futex_wait_wake_flow() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        mem.write_u32(0x1000, 2).unwrap();

        // FUTEX_WAIT (valor casa) -> Block com token = tid lógico (cru p/ main).
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 0x80, 2, 0, 0, 0]);
        let d = k.syscall(tid(1), req, &mut c, &mut mem).unwrap();
        assert_eq!(
            d,
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        // FUTEX_WAKE(1) acorda o waiter e devolve 1.
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 0x81, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 1);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        // FUTEX_WAIT com valor errado -> -EAGAIN.
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 0, 9, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );

        // clone ABI arm64: (flags, stack, parent_tidptr, tls, child_tidptr).
        c.pc = 0x4000;
        c.set_x(5, 0x1234);
        let flags = 0x100u64 | 0x1_0000 | 0x0008_0000 | 0x0010_0000 | 0x0020_0000;
        let req = SyscallRequest::new(NR_CLONE, [flags, 0x2000, 0x1100, 0x1200, 0x1108, 0]);
        let logical = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert_eq!(logical, 1001);
        assert_eq!(mem.read_u32(0x1100).unwrap(), 1001); // parent_tidptr
        let reqs = k.take_pending_clones();
        assert_eq!(reqs.len(), 1);
        let child = &reqs[0].context;
        assert_eq!(child.x0(), 0);
        assert_eq!(child.sp, 0x2000);
        assert_eq!(child.tpidr_el0, 0x1200);
        assert_eq!(child.pc, 0x4000);
        assert_eq!(child.x(5), 0x1234);

        // gettid do filho devolve o tid lógico após bind_clone.
        let real_child = tid(2);
        k.bind_clone(logical, real_child);
        let req = SyscallRequest::new(NR_GETTID, [0; 6]);
        assert_eq!(
            ret(k.syscall(real_child, req, &mut c, &mut mem).unwrap()),
            1001
        );

        // exit do filho: CLONE_CHILD_CLEARTID zera child_tidptr.
        let req = SyscallRequest::new(NR_EXIT, [0; 6]);
        let d = k.syscall(real_child, req, &mut c, &mut mem).unwrap();
        assert_eq!(d, SyscallDisposition::Exit { code: 0 });
        assert_eq!(mem.read_u32(0x1108).unwrap(), 0);
    }

    #[test]
    fn getdents64_lists_directory_and_rejects_non_dir() {
        let root = temp_sysroot("dir");
        std::fs::create_dir_all(root.join("system/lib64")).unwrap();
        std::fs::write(root.join("system/lib64/libc.so"), b"c").unwrap();
        std::fs::write(root.join("system/lib64/libm.so"), b"m").unwrap();
        let mut k = MinimalKernel::new().with_sysroot(root.clone());
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x1000, 0x5000, PageProtection::ALL).unwrap();
        let mut c = ctx();
        // openat("/system/lib64", O_RDONLY | O_DIRECTORY)
        let mut path = b"/system/lib64\0".to_vec();
        path.extend_from_slice(&[0u8; 2]);
        mem.write_bytes(0x1000, &path).unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1000, 0o200000, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd >= 3);

        // fstat no fd de diretório: S_IFDIR.
        let req = SyscallRequest::new(NR_FSTAT, [fd, 0x3000, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let mut st = [0u8; 128];
        mem.read_bytes(0x3000, &mut st).unwrap();
        let mode = u32::from_le_bytes(st[16..20].try_into().unwrap());
        assert_eq!(mode & 0o170000, 0o040000);

        // Lê todos os registros de uma vez (buffer de 4096 bytes).
        let req = SyscallRequest::new(NR_GETDENTS64, [fd, 0x4000, 4096, 0, 0, 0]);
        let n = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as usize;
        assert!(n > 0);
        let mut buf = vec![0u8; n];
        mem.read_bytes(0x4000, &mut buf).unwrap();
        let mut names = Vec::new();
        let mut off = 0usize;
        while off < n {
            let reclen = u16::from_le_bytes([buf[off + 16], buf[off + 17]]) as usize;
            let dtype = buf[off + 18];
            let name_end = buf[off + 19..off + reclen]
                .iter()
                .position(|&b| b == 0)
                .unwrap();
            names.push((
                String::from_utf8_lossy(&buf[off + 19..off + 19 + name_end]).to_string(),
                dtype,
            ));
            assert_eq!(reclen % 8, 0);
            off += reclen;
        }
        assert_eq!(off, n);
        assert_eq!(names[0], (".".to_string(), DT_DIR));
        assert_eq!(names[1], ("..".to_string(), DT_DIR));
        assert!(names.contains(&("libc.so".to_string(), DT_REG)));
        assert!(names.contains(&("libm.so".to_string(), DT_REG)));

        // Segunda chamada: fim do diretório (0 bytes).
        let req = SyscallRequest::new(NR_GETDENTS64, [fd, 0x4000, 4096, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);

        // read num fd de diretório falha; getdents64 num arquivo comum -> -ENOTDIR.
        let req = SyscallRequest::new(NR_READ, [fd, 0x4000, 16, 0, 0, 0]);
        let r = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap());
        assert!(r < 0);
        let mut fpath = b"/system/lib64/libc.so\0".to_vec();
        fpath.extend_from_slice(&[0u8; 2]);
        mem.write_bytes(0x1100, &fpath).unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1100, 0, 0, 0, 0]);
        let ffd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_GETDENTS64, [ffd, 0x4000, 4096, 0, 0, 0]);
        let r = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap());
        assert_eq!(r, -(ENOTDIR as i64));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn read_ts(mem: &GuestMemory, addr: u64) -> (u64, u64) {
        let mut b = [0u8; 16];
        mem.read_bytes(addr, &mut b).unwrap();
        (
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
        )
    }

    #[test]
    fn clocks_nanosleep_and_clock_nanosleep_drive_virtual_time() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // MONOTONIC inicial perto de zero; REALTIME tem a época base.
        let req = SyscallRequest::new(NR_CLOCK_GETTIME, [1, 0x1000, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (s0, n0) = read_ts(&mem, 0x1000);
        let m0 = s0 * 1_000_000_000 + n0;
        let req = SyscallRequest::new(NR_CLOCK_GETTIME, [0, 0x1010, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (rs, _) = read_ts(&mem, 0x1010);
        assert!(rs >= REALTIME_BASE_SECS);

        // nanosleep(50 ms) adianta o relógio monotônico (virtual).
        mem.write_bytes(0x1100, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1108, &50_000_000u64.to_le_bytes())
            .unwrap();
        let req = SyscallRequest::new(NR_NANOSLEEP, [0x1100, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_CLOCK_GETTIME, [1, 0x1020, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (s1, n1) = read_ts(&mem, 0x1020);
        let m1 = s1 * 1_000_000_000 + n1;
        assert!(m1 >= m0 + 50_000_000, "m1={m1} m0={m0}");

        // clock_nanosleep relativo de 20 ms avança o offset de novo.
        mem.write_bytes(0x1110, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1118, &20_000_000u64.to_le_bytes())
            .unwrap();
        let req = SyscallRequest::new(NR_CLOCK_NANOSLEEP, [1, 0, 0x1110, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_CLOCK_GETTIME, [1, 0x1030, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (s2, n2) = read_ts(&mem, 0x1030);
        let m2 = s2 * 1_000_000_000 + n2;
        assert!(m2 >= m1 + 20_000_000, "m2={m2} m1={m1}");

        // clock_getres devolve resolução 1 ns.
        let req = SyscallRequest::new(NR_CLOCK_GETRES, [1, 0x1040, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(read_ts(&mem, 0x1040), (0, 1));

        // gettimeofday: época real, microssegundos < 1e6.
        let req = SyscallRequest::new(NR_GETTIMEOFDAY, [0x1050, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (ts, tu) = read_ts(&mem, 0x1050);
        assert!(ts >= REALTIME_BASE_SECS && tu < 1_000_000);
    }

    #[test]
    fn futex_timeout_wakes_with_etimedout_and_bitset_filters_wake() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // Prepara timespec relativo de 10 ms em 0x1100 e o futex em 0x1200.
        mem.write_u32(0x1200, 7).unwrap();
        mem.write_bytes(0x1100, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1108, &10_000_000u64.to_le_bytes())
            .unwrap();
        // tid 1 (lógico 1): WAIT relativo de 10 ms.
        let req = SyscallRequest::new(NR_FUTEX, [0x1200, 0, 7, 0x1100, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        let dl = k.next_wait_deadline().expect("deadline");
        assert!(dl > k.now_ns());
        // Antes do deadline nada expira.
        assert_eq!(k.expire_futex_waits(dl - 1), 0);
        assert!(k.take_wake_requests().is_empty());
        // No deadline expira: wake + x0 pendente = -ETIMEDOUT.
        assert_eq!(k.expire_futex_waits(dl), 1);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(-(ETIMEDOUT as i64)));
        assert_eq!(k.next_wait_deadline(), None);

        // WAIT_BITSET absoluto no passado -> ETIMEDOUT imediato.
        mem.write_bytes(0x1110, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1118, &1u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(
            NR_FUTEX,
            [0x1200, 9 | FUTEX_CLOCK_REALTIME, 7, 0x1110, 0, u64::MAX],
        );
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ETIMEDOUT as i64)
        );

        // Dois waiters com bitsets diferentes: WAKE_BITSET(1) acorda só o 1.
        let req = SyscallRequest::new(NR_FUTEX, [0x1200, 9, 7, 0, 0, 1]);
        let _ = k.syscall(tid(1), req, &mut c, &mut mem).unwrap();
        let req = SyscallRequest::new(NR_FUTEX, [0x1200, 9, 7, 0, 0, 2]);
        let _ = k.syscall(tid(2), req, &mut c, &mut mem).unwrap();
        let req = SyscallRequest::new(NR_FUTEX, [0x1200, 10, 8, 0, 0, 1]);
        assert_eq!(ret(k.syscall(tid(3), req, &mut c, &mut mem).unwrap()), 1);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(0));
        // O segundo waiter (bitset 2) continua esperando.
        assert_eq!(k.next_wait_deadline(), None);
        let req = SyscallRequest::new(NR_FUTEX, [0x1200, 10, 8, 0, 0, 2]);
        assert_eq!(ret(k.syscall(tid(3), req, &mut c, &mut mem).unwrap()), 1);
        assert_eq!(k.take_wake_requests(), vec![tid(2)]);
        assert_eq!(k.take_pending_x0(tid(2)), Some(0));
    }

    #[test]
    fn pipe2_nonblock_blocking_read_write_eof_and_epipe() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x100000, 0x30000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        // pipe2(&fds, 0) em 0x1000: fds [3, 4].
        let req = SyscallRequest::new(NR_PIPE2, [0x1000, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u32(0x1000).unwrap(), 3);
        assert_eq!(mem.read_u32(0x1004).unwrap(), 4);
        // pipe2 nao-bloqueante em 0x1008: fds [5, 6].
        let req = SyscallRequest::new(NR_PIPE2, [0x1008, O_NONBLOCK, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (r5, w6) = (
            mem.read_u32(0x1008).unwrap() as u64,
            mem.read_u32(0x100c).unwrap() as u64,
        );
        // F_GETFL reflete O_NONBLOCK na ponta de leitura.
        let req = SyscallRequest::new(NR_FCNTL, [r5, 3, 0, 0, 0, 0]);
        let fl = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap());
        assert_eq!(fl as u64 & O_NONBLOCK, O_NONBLOCK);
        // read vazio nao-bloqueante -> -EAGAIN.
        let req = SyscallRequest::new(NR_READ, [r5, 0x1100, 16, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );

        // Leitura bloqueante da tid 1 no fd 3 -> Block token 1.
        let req = SyscallRequest::new(NR_READ, [3, 0x1200, 16, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        // Escrita da tid 2 no fd 4: atende o leitor e o acorda com x0 = 2.
        mem.write_bytes(0x1300, b"hi").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [4, 0x1300, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 2);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(2));
        let mut got = [0u8; 2];
        mem.read_bytes(0x1200, &mut got).unwrap();
        assert_eq!(&got, b"hi");

        // Escrita grande bloqueante (70000 > PIPE_CAP 65536): tid 2 bloqueia
        // com 65536 gravados; a leitura da tid 3 drena e libera o resto.
        let big = vec![0xABu8; 70000];
        mem.write_bytes(0x100000, &big).unwrap();
        let req = SyscallRequest::new(NR_WRITE, [4, 0x100000, 70000, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(2), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(2)
            }
        );
        let req = SyscallRequest::new(NR_READ, [3, 0x110000, 70000, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(3), req, &mut c, &mut mem).unwrap()),
            PIPE_CAP as i64
        );
        // O escritor foi acordado com o total (70000).
        assert_eq!(k.take_wake_requests(), vec![tid(2)]);
        assert_eq!(k.take_pending_x0(tid(2)), Some(70000));
        // O restante (4464) ja esta no buffer: read devolve o resto.
        let req = SyscallRequest::new(NR_READ, [3, 0x110000, 70000, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(3), req, &mut c, &mut mem).unwrap()),
            (70000 - PIPE_CAP) as i64
        );
        let mut tail = [0u8; 4];
        mem.read_bytes(0x110000, &mut tail).unwrap();
        assert_eq!(tail, [0xAB; 4]);

        // EOF: fecha a escrita (fd 4) -> read devolve 0.
        let req = SyscallRequest::new(NR_CLOSE, [4, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_READ, [3, 0x1200, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);

        // EPIPE: fecha a leitura (fd 3) do outro pipe (fd 5/6) e escreve.
        // Com SIGPIPE em SIG_IGN a escrita devolve -EPIPE sem entregar sinal.
        mem.write_bytes(0x1400, &1u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [13, 0x1400, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_CLOSE, [5, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_WRITE, [w6, 0x1300, 1, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EPIPE as i64)
        );
    }

    #[test]
    fn eventfd_and_ppoll_readiness_timeout_wake() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // eventfd2(0, EFD_NONBLOCK) -> fd 3.
        let req = SyscallRequest::new(NR_EVENTFD2, [0, EFD_NONBLOCK, 0, 0, 0, 0]);
        let efd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        // read vazio -> EAGAIN.
        let req = SyscallRequest::new(NR_READ, [efd, 0x1100, 8, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );
        // write(3) -> 8; read -> 3; read -> EAGAIN.
        mem.write_bytes(0x1108, &3u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_WRITE, [efd, 0x1108, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);
        let req = SyscallRequest::new(NR_READ, [efd, 0x1100, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);
        assert_eq!(mem.read_u64(0x1100).unwrap(), 3);
        let req = SyscallRequest::new(NR_READ, [efd, 0x1100, 8, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );

        // EFD_SEMAPHORE: write(3) -> tres reads devolvem 1.
        let req = SyscallRequest::new(NR_EVENTFD2, [0, EFD_SEMAPHORE | EFD_NONBLOCK, 0, 0, 0, 0]);
        let sfd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_WRITE, [sfd, 0x1108, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);
        for _ in 0..3 {
            let req = SyscallRequest::new(NR_READ, [sfd, 0x1100, 8, 0, 0, 0]);
            assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);
            assert_eq!(mem.read_u64(0x1100).unwrap(), 1);
        }
        let req = SyscallRequest::new(NR_READ, [sfd, 0x1100, 8, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );

        // ppoll no efd (vazio) com timeout de 10 ms -> Block token 1.
        // pollfd em 0x1200: fd=efd, events=POLLIN, revents=0.
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&(efd as u32).to_le_bytes());
        pfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
        mem.write_bytes(0x1200, &pfd).unwrap();
        mem.write_bytes(0x1210, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1218, &10_000_000u64.to_le_bytes())
            .unwrap();
        let req = SyscallRequest::new(NR_PPOLL, [0x1200, 1, 0x1210, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        // write(7) da tid 2 no eventfd: notify_pollers grava revents=POLLIN
        // e acorda a tid 1 com x0 = 1.
        mem.write_bytes(0x1108, &7u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_WRITE, [efd, 0x1108, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 8);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(1));
        let mut rv = [0u8; 2];
        mem.read_bytes(0x1206, &mut rv).unwrap();
        assert_eq!(u16::from_le_bytes(rv), POLLIN);
        // Consome o 7.
        let req = SyscallRequest::new(NR_READ, [efd, 0x1100, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);
        assert_eq!(mem.read_u64(0x1100).unwrap(), 7);

        // ppoll de novo (vazio) com timeout -> expira com x0 = 0.
        mem.write_bytes(0x1206, &0u16.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_PPOLL, [0x1200, 1, 0x1210, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        let dl = k.next_wait_deadline().expect("deadline do ppoll");
        assert_eq!(k.expire_futex_waits(dl - 1), 0);
        assert_eq!(k.expire_futex_waits(dl), 1);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(0));
        assert_eq!(k.next_wait_deadline(), None);
    }

    #[test]
    fn epoll_create_ctl_pwait_timeout_and_close_removal() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        let req = SyscallRequest::new(NR_EVENTFD2, [0, EFD_NONBLOCK, 0, 0, 0, 0]);
        let efd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]);
        let epfd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;

        // struct epoll_event (16 B): events=EPOLLIN em 0x1100, data em 0x1108.
        mem.write_bytes(0x1100, &(POLLIN as u32).to_le_bytes())
            .unwrap();
        mem.write_bytes(0x1108, &0xABCDu64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_EPOLL_CTL, [epfd, 1, efd, 0x1100, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // ADD duplicado -> -EEXIST.
        let req = SyscallRequest::new(NR_EPOLL_CTL, [epfd, 1, efd, 0x1100, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EEXIST as i64)
        );
        // epoll_pwait(timeout 0) sem eventos -> 0.
        let req = SyscallRequest::new(NR_EPOLL_PWAIT, [epfd, 0x1200, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);

        // epoll_pwait(-1) bloqueia (token 1); write no eventfd acorda com 1 e
        // grava o evento pronto (events=EPOLLIN, data=0xABCD) em 0x1200.
        let req = SyscallRequest::new(NR_EPOLL_PWAIT, [epfd, 0x1200, 4, u64::MAX, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        mem.write_bytes(0x1108, &7u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_WRITE, [efd, 0x1108, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 8);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(1));
        let mut ev = [0u8; 16];
        mem.read_bytes(0x1200, &mut ev).unwrap();
        assert_eq!(
            u32::from_le_bytes(ev[0..4].try_into().unwrap()),
            POLLIN as u32
        );
        assert_eq!(u64::from_le_bytes(ev[8..16].try_into().unwrap()), 0xABCD);
        // Consome o eventfd (zera contador).
        let req = SyscallRequest::new(NR_READ, [efd, 0x1300, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);

        // Sem eventos: epoll_pwait com timeout de 5 ms bloqueia e expira 0.
        mem.write_bytes(0x1210, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1218, &5_000_000u64.to_le_bytes())
            .unwrap();
        let req = SyscallRequest::new(NR_EPOLL_PWAIT, [epfd, 0x1200, 4, 5, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        let dl = k.next_wait_deadline().expect("deadline do epoll_pwait");
        assert_eq!(k.expire_futex_waits(dl), 1);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(0));

        // Fechar o fd registrado o remove dos interesses do epoll.
        let req = SyscallRequest::new(NR_CLOSE, [efd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_EPOLL_PWAIT, [epfd, 0x1200, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
    }

    #[test]
    fn socketpair_stream_dgram_shutdown_and_poll() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // socketpair(AF_UNIX, SOCK_STREAM, 0, sv@0x1000) -> fds 3, 4 (com a
        // thread principal de tid 1); o par do cliente é tid 2 só p/ sendto.
        let req = SyscallRequest::new(NR_SOCKETPAIR, [1, 1, 0, 0x1000, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let a = mem.read_u32(0x1000).unwrap() as u64;
        let b = mem.read_u32(0x1004).unwrap() as u64;
        mem.write_bytes(0x1100, b"hi").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [a, 0x1100, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let req = SyscallRequest::new(NR_READ, [b, 0x1110, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let mut got = [0u8; 2];
        mem.read_bytes(0x1110, &mut got).unwrap();
        assert_eq!(&got, b"hi");

        // recvfrom bloqueante da tid 1 -> sendto da tid 2 acorda com 2.
        let req = SyscallRequest::new(NR_RECVFROM, [b, 0x1120, 16, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        mem.write_bytes(0x1100, b"xy").unwrap();
        let req = SyscallRequest::new(NR_SENDTO, [a, 0x1100, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 2);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(2));
        let mut got2 = [0u8; 2];
        mem.read_bytes(0x1120, &mut got2).unwrap();
        assert_eq!(&got2, b"xy");

        // ppoll sobre b: escreve em a -> POLLIN.
        let req = SyscallRequest::new(NR_WRITE, [a, 0x1100, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&(b as u32).to_le_bytes());
        pfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
        mem.write_bytes(0x1200, &pfd).unwrap();
        let req = SyscallRequest::new(NR_PPOLL, [0x1200, 1, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        let mut rv = [0u8; 2];
        mem.read_bytes(0x1206, &mut rv).unwrap();
        assert_eq!(u16::from_le_bytes(rv) & POLLIN, POLLIN);
        // Consome o byte para o pipe rx ficar vazio antes do shutdown.
        let req = SyscallRequest::new(NR_READ, [b, 0x1110, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);

        // shutdown(SHUT_WR) em a -> EOF em b; write em a -> -EPIPE.
        let req = SyscallRequest::new(NR_SHUTDOWN, [a, 1, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_READ, [b, 0x1110, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_WRITE, [a, 0x1100, 1, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EPIPE as i64)
        );

        // SOCK_DGRAM: fronteiras preservadas + truncamento descarta o resto.
        let req = SyscallRequest::new(NR_SOCKETPAIR, [1, 2, 0, 0x1010, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let da = mem.read_u32(0x1010).unwrap() as u64;
        let db = mem.read_u32(0x1014).unwrap() as u64;
        mem.write_bytes(0x1100, b"one").unwrap();
        let req = SyscallRequest::new(NR_SENDTO, [da, 0x1100, 3, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 3);
        mem.write_bytes(0x1100, b"abcdef").unwrap();
        let req = SyscallRequest::new(NR_SENDTO, [da, 0x1100, 6, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 6);
        let req = SyscallRequest::new(NR_RECVFROM, [db, 0x1140, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 3);
        let mut dg = [0u8; 3];
        mem.read_bytes(0x1140, &mut dg).unwrap();
        assert_eq!(&dg, b"one");
        // Buffer de 2 bytes trunca "abcdef" para "ab" e descarta "cdef".
        let req = SyscallRequest::new(NR_RECVFROM, [db, 0x1140, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let mut dg2 = [0u8; 2];
        mem.read_bytes(0x1140, &mut dg2).unwrap();
        assert_eq!(&dg2, b"ab");
        mem.write_bytes(0x1100, b"xy").unwrap();
        let req = SyscallRequest::new(NR_SENDTO, [da, 0x1100, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let req = SyscallRequest::new(NR_RECVFROM, [db, 0x1140, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let mut dg3 = [0u8; 2];
        mem.read_bytes(0x1140, &mut dg3).unwrap();
        assert_eq!(&dg3, b"xy");
    }

    fn put_sun(mem: &mut GuestMemory, at: u64, path: &str) -> u64 {
        let mut b = vec![0u8; 2 + path.len() + 1];
        b[0] = 1; // AF_UNIX
        b[2..2 + path.len()].copy_from_slice(path.as_bytes());
        mem.write_bytes(at, &b).unwrap();
        b.len() as u64
    }

    #[test]
    fn unix_socket_path_stream_dgram_and_accept_wakeup() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // socket(AF_UNIX, SOCK_STREAM, 0) -> fd 3; bind "/tmp/s"; listen.
        let req = SyscallRequest::new(NR_SOCKET, [1, 1, 0, 0, 0, 0]);
        let srv = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let slen = put_sun(&mut mem, 0x1020, "/tmp/s");
        let req = SyscallRequest::new(NR_BIND, [srv, 0x1020, slen, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // bind duplicado -> -EADDRINUSE.
        let req = SyscallRequest::new(NR_SOCKET, [1, 1, 0, 0, 0, 0]);
        let srv2 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_BIND, [srv2, 0x1020, slen, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EADDRINUSE as i64)
        );
        let req = SyscallRequest::new(NR_LISTEN, [srv, 4, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // accept4 nao-bloqueante sem conexoes -> -EAGAIN.
        let req = SyscallRequest::new(NR_ACCEPT4, [srv, 0, 0, O_NONBLOCK, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );
        // accept bloqueante da tid 1 -> Block token 1.
        let req = SyscallRequest::new(NR_ACCEPT, [srv, 0, 0, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        // connect da tid 2 (fd 5): entrega fd novo (6) a tid 1.
        let req = SyscallRequest::new(NR_SOCKET, [1, 1, 0, 0, 0, 0]);
        let cli = ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_CONNECT, [cli, 0x1020, slen, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        let cfd = k.take_pending_x0(tid(1)).unwrap() as u64;
        assert!(cfd >= 6);
        // Dados fluem pelo par conectado.
        mem.write_bytes(0x1200, b"hi").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [cli, 0x1200, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 2);
        let req = SyscallRequest::new(NR_READ, [cfd, 0x1210, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let mut got = [0u8; 2];
        mem.read_bytes(0x1210, &mut got).unwrap();
        assert_eq!(&got, b"hi");
        // getsockname no listener devolve o caminho vinculado.
        mem.write_bytes(0x1300, &[0u8; 110]).unwrap();
        mem.write_bytes(0x1040, &110u32.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_GETSOCKNAME, [srv, 0x1300, 0x1040, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let mut nm = [0u8; 8];
        mem.read_bytes(0x1302, &mut nm).unwrap();
        assert_eq!(&nm[..6], b"/tmp/s");
        // DGRAM por caminho: bind no fd 7, sendto do fd 10 para "/tmp/d".
        let req = SyscallRequest::new(NR_SOCKET, [1, 2, 0, 0, 0, 0]);
        let d1 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_SOCKET, [1, 2, 0, 0, 0, 0]);
        let d2 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let dlen = put_sun(&mut mem, 0x1020, "/tmp/d");
        let req = SyscallRequest::new(NR_BIND, [d1, 0x1020, dlen, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        mem.write_bytes(0x1220, b"xy").unwrap();
        let req = SyscallRequest::new(NR_SENDTO, [d2, 0x1220, 2, 0, 0x1020, dlen]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let req = SyscallRequest::new(NR_RECVFROM, [d1, 0x1230, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let mut dg = [0u8; 2];
        mem.read_bytes(0x1230, &mut dg).unwrap();
        assert_eq!(&dg, b"xy");
    }

    #[test]
    fn huge_prot_none_reservation_and_mremap_fixed_copy() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // Reserva PROT_NONE de 128 GiB (CFI shadow): base na janela de 16 GiB.
        let req = SyscallRequest::new(NR_MMAP, [0, 1u64 << 37, 0, 0x22, u64::MAX, 0]);
        let base = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!((HUGE_START..RESERVE_LIMIT).contains(&base));
        // mprotect materializa uma página dentro da reserva gigante.
        let req = SyscallRequest::new(NR_MPROTECT, [base + 0x4000, 0x1000, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.protection(base + 0x4000), Some(PageProtection::READ));
        // Origem RW com conteúdo, mprotect READ, mremap(MAYMOVE|FIXED) sobre a
        // página da reserva: conteúdo e proteção READ preservados (o copy do
        // mremap não pode falhar por write_guest em página só-leitura).
        mem.map_zeroed(0x2000, 0x1000, PageProtection::READ_WRITE)
            .unwrap();
        mem.write_bytes(0x2010, b"SHADOW").unwrap();
        let req = SyscallRequest::new(NR_MPROTECT, [0x2000, 0x1000, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_MREMAP, [0x2000, 0x1000, 0x1000, 3, base + 0x4000, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            (base + 0x4000) as i64
        );
        let mut b = [0u8; 6];
        mem.read_bytes(base + 0x4010, &mut b).unwrap();
        assert_eq!(&b, b"SHADOW");
        assert_eq!(mem.protection(base + 0x4000), Some(PageProtection::READ));
        assert!(mem.protection(0x2000).is_none());
    }

    fn read_proc(
        k: &mut MinimalKernel,
        c: &mut GuestCpuContext,
        mem: &mut GuestMemory,
        path: &str,
    ) -> Vec<u8> {
        let mut p = path.as_bytes().to_vec();
        p.push(0);
        mem.write_bytes(0x1020, &p).unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1020, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, c, mem).unwrap()) as u64;
        assert!(fd >= 3, "open {path}");
        let req = SyscallRequest::new(NR_READ, [fd, 0x1200, 2048, 0, 0, 0]);
        let n = ret(k.syscall(tid(1), req, c, mem).unwrap()) as usize;
        let req = SyscallRequest::new(NR_CLOSE, [fd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, c, mem).unwrap()), 0);
        let mut b = vec![0u8; n];
        mem.read_bytes(0x1200, &mut b).unwrap();
        b
    }

    #[test]
    fn proc_stat_statm_limits_status_comm_prctl_and_sysinfo() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        let stat =
            String::from_utf8(read_proc(&mut k, &mut c, &mut mem, "/proc/self/stat")).unwrap();
        assert!(stat.starts_with("1000 (probe) R "), "{stat}");
        assert_eq!(stat.trim_end().split(' ').count(), 52);
        let statm =
            String::from_utf8(read_proc(&mut k, &mut c, &mut mem, "/proc/self/statm")).unwrap();
        let size: u64 = statm.split(' ').next().unwrap().parse().unwrap();
        assert!(size > 0);
        let limits =
            String::from_utf8(read_proc(&mut k, &mut c, &mut mem, "/proc/self/limits")).unwrap();
        assert!(limits.contains("Max open files") && limits.contains("Max stack size"));
        let status =
            String::from_utf8(read_proc(&mut k, &mut c, &mut mem, "/proc/self/status")).unwrap();
        assert!(status.contains("Name:\tprobe\n"));
        assert!(status.contains("Threads:\t1\n"));
        assert!(status.contains("VmSize:\t") && status.contains("CapEff:"));
        let comm = read_proc(&mut k, &mut c, &mut mem, "/proc/self/comm");
        assert_eq!(comm, b"probe\n");

        // prctl(PR_SET_NAME) na tid lógica 7 -> PR_GET_NAME e task/7/comm.
        mem.write_bytes(0x1100, b"worker1\0").unwrap();
        let req = SyscallRequest::new(NR_PRCTL, [15, 0x1100, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(7), req, &mut c, &mut mem).unwrap()), 0);
        mem.write_bytes(0x1110, &[0u8; 16]).unwrap();
        let req = SyscallRequest::new(NR_PRCTL, [16, 0x1110, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(7), req, &mut c, &mut mem).unwrap()), 0);
        let mut nb = [0u8; 16];
        mem.read_bytes(0x1110, &mut nb).unwrap();
        assert_eq!(&nb[..7], b"worker1");
        assert_eq!(nb[7], 0);
        let tcomm = read_proc(&mut k, &mut c, &mut mem, "/proc/self/task/7/comm");
        assert_eq!(tcomm, b"worker1\n");

        // sysinfo: mem_unit=1, totalram/freeram > 0, procs >= 1.
        let req = SyscallRequest::new(NR_SYSINFO, [0x1700, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u32(0x1700 + 104).unwrap(), 1);
        assert!(mem.read_u64(0x1700 + 32).unwrap() > 0);
        assert!(mem.read_u64(0x1700 + 40).unwrap() > 0);
        let mut pb = [0u8; 2];
        mem.read_bytes(0x1700 + 80, &mut pb).unwrap();
        assert!(u16::from_le_bytes(pb) >= 1);
        // getrusage: zera a estrutura de 144 bytes.
        mem.write_bytes(0x1700, &[0xFFu8; 144]).unwrap();
        let req = SyscallRequest::new(NR_GETRUSAGE, [0, 0x1700, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1700).unwrap(), 0);
        assert_eq!(mem.read_u64(0x1700 + 136).unwrap(), 0);
    }

    #[test]
    fn signal_masks_pending_unblock_and_altstack_delivery() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x7F000, 0x2000, PageProtection::READ_WRITE)
            .unwrap();
        mem.map_zeroed(0x90000, 0x4000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        c.pc = 0x12340;
        c.sp = 0x80F00;
        c.set_x(5, 0x55);
        c.set_x0(0x77);

        // Instala handler de SIGUSR1 (10) em 0x4000 (struct kernel: handler,
        // flags, restorer).
        mem.write_bytes(0x1000, &0x4000u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1008, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1010, &0u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [10, 0x1000, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);

        // Bloqueia SIGUSR1 (bit 9) e consulta old (0).
        mem.write_bytes(0x1100, &(1u64 << 9).to_le_bytes()).unwrap();
        mem.write_bytes(0x1110, &0xFFFFu64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGPROCMASK, [0, 0x1100, 0x1110, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1110).unwrap(), 0);

        // kill(getpid, SIGUSR1) com sinal bloqueado: nao entrega, fica pendente.
        let req = SyscallRequest::new(NR_KILL, [k.pid as u64, 10, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(c.pc, 0x12340);
        let req = SyscallRequest::new(NR_RT_SIGPENDING, [0x1120, 8, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1120).unwrap(), 1u64 << 9);

        // Desbloqueia: entrega sincrona (x0=10 p/ o handler; frame na pilha).
        let req = SyscallRequest::new(NR_RT_SIGPROCMASK, [1, 0x1100, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 10);
        assert_eq!(c.pc, 0x4000);
        assert_eq!(c.x[30], 0x7FFF_0000);
        let frame_sp = (0x80F00u64 - SIG_FRAME_SIZE) & !0xF;
        assert_eq!(c.sp, frame_sp);
        let req = SyscallRequest::new(NR_RT_SIGPENDING, [0x1120, 8, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1120).unwrap(), 0);

        // rt_sigreturn restaura pc/sp/x5/x0.
        let req = SyscallRequest::new(NR_RT_SIGRETURN, [0; 6]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(c.pc, 0x12340);
        assert_eq!(c.sp, 0x80F00);
        assert_eq!(c.x(5), 0x55);
        assert_eq!(c.x0(), 0);

        // sigaltstack + SA_ONSTACK: frame vai para o topo da altstack.
        let mut ss = [0u8; 24];
        ss[0..8].copy_from_slice(&0x90000u64.to_le_bytes());
        ss[16..24].copy_from_slice(&0x4000u64.to_le_bytes());
        mem.write_bytes(0x1200, &ss).unwrap();
        let req = SyscallRequest::new(NR_SIGALTSTACK, [0x1200, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        mem.write_bytes(0x1008, &SA_ONSTACK.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [10, 0x1000, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_TGKILL, [k.pid as u64, 1000, 10, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 10);
        let alt_frame = (0x94000u64 - SIG_FRAME_SIZE) & !0xF;
        assert_eq!(c.sp, alt_frame);
        // sigaltstack reporta SS_ONSTACK enquanto o SP esta na altstack.
        mem.write_bytes(0x1240, &[0u8; 24]).unwrap();
        let req = SyscallRequest::new(NR_SIGALTSTACK, [0, 0x1240, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let mut q = [0u8; 24];
        mem.read_bytes(0x1240, &mut q).unwrap();
        assert_eq!(u32::from_le_bytes(q[8..12].try_into().unwrap()), SS_ONSTACK);
        let req = SyscallRequest::new(NR_RT_SIGRETURN, [0; 6]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(c.sp, 0x80F00);
        // kill para pid inexistente -> -ESRCH.
        let req = SyscallRequest::new(NR_KILL, [99999, 10, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ESRCH as i64)
        );
    }

    #[test]
    fn sendmsg_recvmsg_scm_rights_and_blocking_recv() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // socketpair stream em 0x10c0 -> fds 3,4; pipe2 em 0x10d0 -> 5,6.
        let req = SyscallRequest::new(NR_SOCKETPAIR, [1, 1, 0, 0x10c0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (sv0, sv1) = (
            mem.read_u32(0x10c0).unwrap() as u64,
            mem.read_u32(0x10c4).unwrap() as u64,
        );
        let req = SyscallRequest::new(NR_PIPE2, [0x10d0, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (pr, pw) = (
            mem.read_u32(0x10d0).unwrap() as u64,
            mem.read_u32(0x10d4).unwrap() as u64,
        );
        // msghdr de envio em 0x1000: iov 0x1040 -> 0x1060 ("a"),
        // controle 0x1080 (SCM_RIGHTS com pw).
        mem.write_bytes(0x1060, b"a").unwrap();
        mem.write_bytes(0x1040, &0x1060u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1048, &1u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1080, &20u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1088, &1i32.to_le_bytes()).unwrap();
        mem.write_bytes(0x108c, &1i32.to_le_bytes()).unwrap();
        mem.write_bytes(0x1090, &(pw as u32).to_le_bytes()).unwrap();
        let mut mh = [0u8; 56];
        mh[16..24].copy_from_slice(&0x1040u64.to_le_bytes());
        mh[24..32].copy_from_slice(&1u64.to_le_bytes());
        mh[32..40].copy_from_slice(&0x1080u64.to_le_bytes());
        mh[40..48].copy_from_slice(&24u64.to_le_bytes());
        mem.write_bytes(0x1000, &mh).unwrap();
        let req = SyscallRequest::new(NR_SENDMSG, [sv0, 0x1000, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);

        // msghdr de recepcao em 0x1100: iov 0x1140 -> 0x1160, controle 0x1180.
        mem.write_bytes(0x1100, &[0u8; 56]).unwrap();
        mem.write_bytes(0x1140, &0x1160u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1148, &16u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1100 + 16, &0x1140u64.to_le_bytes())
            .unwrap();
        mem.write_bytes(0x1100 + 24, &1u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1100 + 32, &0x1180u64.to_le_bytes())
            .unwrap();
        mem.write_bytes(0x1100 + 40, &64u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RECVMSG, [sv1, 0x1100, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        let mut b = [0u8; 1];
        mem.read_bytes(0x1160, &mut b).unwrap();
        assert_eq!(b[0], b'a');
        assert_eq!(mem.read_u64(0x1100 + 40).unwrap(), 20);
        assert_eq!(mem.read_u64(0x1180).unwrap(), 20);
        assert_eq!(mem.read_u32(0x1188).unwrap(), 1);
        assert_eq!(mem.read_u32(0x118c).unwrap(), 1);
        let newfd = mem.read_u32(0x1190).unwrap() as u64;
        assert!(newfd >= 7 && newfd != pw);
        // O fd recebido aponta para a mesma ponta de escrita do pipe.
        mem.write_bytes(0x1064, b"z").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [newfd, 0x1064, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        let req = SyscallRequest::new(NR_READ, [pr, 0x1068, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        mem.read_bytes(0x1068, &mut b).unwrap();
        assert_eq!(b[0], b'z');

        // recvmsg bloqueante (sem controle): acorda com os dados nos iovecs.
        let req = SyscallRequest::new(NR_SOCKETPAIR, [1, 1, 0, 0x10e0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (sa, sb) = (
            mem.read_u32(0x10e0).unwrap() as u64,
            mem.read_u32(0x10e4).unwrap() as u64,
        );
        mem.write_bytes(0x1200, &[0u8; 56]).unwrap();
        mem.write_bytes(0x1240, &0x1260u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1248, &8u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1200 + 16, &0x1240u64.to_le_bytes())
            .unwrap();
        mem.write_bytes(0x1200 + 24, &1u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RECVMSG, [sb, 0x1200, 0, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        // sendmsg "b" sem controle da tid 2 (msghdr 0x1400, iovec 0x1440,
        // dados 0x1450 — sem sobrepor o msghdr).
        mem.write_bytes(0x1450, b"b").unwrap();
        mem.write_bytes(0x1400, &[0u8; 56]).unwrap();
        mem.write_bytes(0x1440, &0x1450u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1448, &1u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1400 + 16, &0x1440u64.to_le_bytes())
            .unwrap();
        mem.write_bytes(0x1400 + 24, &1u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_SENDMSG, [sa, 0x1400, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 1);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(1));
        mem.read_bytes(0x1260, &mut b).unwrap();
        assert_eq!(b[0], b'b');
    }

    #[test]
    fn signal_cross_thread_pending_and_try_deliver() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x7F000, 0x2000, PageProtection::READ_WRITE)
            .unwrap();
        k.bind_clone(1001, tid(2));
        k.bind_clone(1002, tid(3));
        // Handler de SIGUSR2 (12) em 0x4000.
        mem.write_bytes(0x1000, &0x4000u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1008, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1010, &0u64.to_le_bytes()).unwrap();
        let mut c = ctx();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [12, 0x1000, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);

        // tkill(1001, 12) da main: pendente na 1001 + acorda a real tid(2).
        let req = SyscallRequest::new(NR_TKILL, [1001, 12, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(k.take_wake_requests(), vec![tid(2)]);
        let mut tctx = ctx();
        tctx.pc = 0x56780;
        tctx.sp = 0x80F00;
        assert_eq!(
            k.try_deliver_pending(tid(2), &mut tctx, &mut mem),
            Some(SigDelivery::Frame(12))
        );
        assert_eq!(tctx.pc, 0x4000);
        assert_eq!(tctx.x[30], 0x7FFF_0000);
        assert_eq!(tctx.sp, (0x80F00u64 - SIG_FRAME_SIZE) & !0xF);
        // Consumido: nao entrega de novo.
        assert_eq!(k.try_deliver_pending(tid(2), &mut tctx, &mut mem), None);

        // Com SIGUSR2 bloqueado na 1002: pendente, try_deliver nao entrega.
        mem.write_bytes(0x1100, &(1u64 << 11).to_le_bytes())
            .unwrap();
        let req = SyscallRequest::new(NR_RT_SIGPROCMASK, [0, 0x1100, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(3), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_TKILL, [1002, 12, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(k.take_wake_requests(), vec![tid(3)]);
        let mut tctx2 = ctx();
        tctx2.pc = 0x60000;
        tctx2.sp = 0x80F00;
        assert_eq!(k.try_deliver_pending(tid(3), &mut tctx2, &mut mem), None);
        assert_eq!(tctx2.pc, 0x60000);
        let req = SyscallRequest::new(NR_RT_SIGPENDING, [0x1120, 8, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(3), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1120).unwrap(), 1u64 << 11);
    }

    #[test]
    fn sigtimedwait_sigsuspend_and_sigqueue_state() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x7F000, 0x2000, PageProtection::READ_WRITE)
            .unwrap();
        k.bind_clone(1001, tid(2)); // "outra thread" p/ tkill cross-thread
        let mut c = ctx();
        // Handler de SIGUSR1 (10) em 0x4000.
        mem.write_bytes(0x1020, &0x4000u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1028, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1030, &0u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [10, 0x1020, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);

        // rt_sigtimedwait({SIGUSR1}, info=0x1100, tmo=10ms) -> Block token 1.
        mem.write_bytes(0x1040, &(1u64 << 9).to_le_bytes()).unwrap();
        mem.write_bytes(0x1050, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1058, &10_000_000u64.to_le_bytes())
            .unwrap();
        let req = SyscallRequest::new(NR_RT_SIGTIMEDWAIT, [0x1040, 0x1100, 0x1050, 8, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        // tkill(1, SIGUSR1) da "outra thread" (tid 2, lógica 1001): pendente
        // na tid 1 + wake; o waiter de sigtimedwait recebe o sinal.
        let req = SyscallRequest::new(NR_TKILL, [1000, 10, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.try_wake_sigwait(tid(1), &mut mem), Some(10));
        assert_eq!(mem.read_u32(0x1100).unwrap(), 10);
        assert_eq!(k.try_wake_sigwait(tid(1), &mut mem), None);

        // Timeout de 5 ms sem sinal -> expira com -EAGAIN.
        mem.write_bytes(0x1048, &(1u64 << 11).to_le_bytes())
            .unwrap();
        mem.write_bytes(0x1050, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1058, &5_000_000u64.to_le_bytes())
            .unwrap();
        let req = SyscallRequest::new(NR_RT_SIGTIMEDWAIT, [0x1048, 0x1100, 0x1050, 8, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        let dl = k.next_wait_deadline().expect("deadline do sigtimedwait");
        assert_eq!(k.expire_futex_waits(dl), 1);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(-(EAGAIN as i64)));

        // Bloqueia SIGUSR1 na tid 1; rt_tgsigqueueinfo(self, 1, SIGUSR1, info
        // com si_value=42 em +24) -> pendente; sigtimedwait com pendente
        // devolve o siginfo enfileirado.
        mem.write_bytes(0x1040, &(1u64 << 9).to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGPROCMASK, [0, 0x1040, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        mem.write_bytes(0x1300, &[0u8; 128]).unwrap();
        mem.write_bytes(0x1300, &10i32.to_le_bytes()).unwrap();
        mem.write_bytes(0x1308, &(-1i32).to_le_bytes()).unwrap(); // SI_QUEUE
        mem.write_bytes(0x1318, &42i32.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_TGSIGQUEUEINFO, [1000, 1000, 10, 0x1300, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_RT_SIGTIMEDWAIT, [0x1040, 0x1100, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 10);
        assert_eq!(mem.read_u32(0x1100).unwrap(), 10);
        assert_eq!(mem.read_u32(0x1108).unwrap() as i32, -1);
        assert_eq!(mem.read_u32(0x1118).unwrap(), 42);

        // rt_sigsuspend(mask vazio): bloqueia; tkill da outra thread entrega
        // com a máscara nova e restaura a antiga (SIGUSR1 bloqueado).
        mem.write_bytes(0x1060, &0u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGSUSPEND, [0x1060, 8, 0, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        let req = SyscallRequest::new(NR_TKILL, [1000, 10, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        let mut tctx = ctx();
        tctx.pc = 0x1234;
        tctx.sp = 0x80F00;
        assert_eq!(
            k.try_deliver_pending(tid(1), &mut tctx, &mut mem),
            Some(SigDelivery::Frame(10))
        );
        assert_eq!(tctx.pc, 0x4000);
        let req = SyscallRequest::new(NR_RT_SIGPROCMASK, [0, 0, 0x1600, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_ne!(mem.read_u64(0x1600).unwrap() & (1u64 << 9), 0);
        // SIGKILL no set de sigtimedwait -> -EINVAL.
        mem.write_bytes(0x1048, &(1u64 << 8).to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGTIMEDWAIT, [0x1048, 0x1100, 0, 8, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
    }

    #[test]
    fn umask_rlimits_getcwd_and_dev_zero_urandom() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // umask: padrão 022; set 077 devolve 022.
        let req = SyscallRequest::new(NR_UMASK, [0o077, 0, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            0o022
        );
        let req = SyscallRequest::new(NR_UMASK, [0o022, 0, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            0o077
        );
        // getcwd: "/" + NUL (2 bytes); buffer pequeno -> -ERANGE(34).
        let req = SyscallRequest::new(NR_GETCWD, [0x1100, 8, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let mut b = [0u8; 2];
        mem.read_bytes(0x1100, &mut b).unwrap();
        assert_eq!(&b, b"/\0");
        let req = SyscallRequest::new(NR_GETCWD, [0x1100, 1, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), -34);

        // getrlimit(RLIMIT_NOFILE=7) padrão 32768/32768; recurso inválido -> EINVAL.
        let req = SyscallRequest::new(NR_GETRLIMIT, [7, 0x1110, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1110).unwrap(), 32768);
        assert_eq!(mem.read_u64(0x1118).unwrap(), 32768);
        let req = SyscallRequest::new(NR_GETRLIMIT, [99, 0x1110, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
        // setrlimit {1024, 4096} e leitura de volta.
        mem.write_bytes(0x1120, &1024u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1128, &4096u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_SETRLIMIT, [7, 0x1120, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_GETRLIMIT, [7, 0x1110, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1110).unwrap(), 1024);
        // setrlimit cur > max -> EINVAL.
        mem.write_bytes(0x1120, &8192u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_SETRLIMIT, [7, 0x1120, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
        // prlimit64: troca para {2048, 4096} e devolve o antigo (1024, 4096).
        mem.write_bytes(0x1120, &2048u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1128, &4096u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_PRLIMIT64, [0, 7, 0x1120, 0x1130, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1130).unwrap(), 1024);
        assert_eq!(mem.read_u64(0x1138).unwrap(), 4096);
        let req = SyscallRequest::new(NR_GETRLIMIT, [7, 0x1110, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1110).unwrap(), 2048);

        // /dev/zero: leituras devolvem zeros (duas vezes, sem EOF); write ok.
        mem.write_bytes(0x1200, b"/dev/zero\0").unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1200, 0, 0, 0, 0]);
        let zf = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(zf >= 3);
        mem.write_bytes(0x1140, &[0xFFu8; 16]).unwrap();
        let req = SyscallRequest::new(NR_READ, [zf, 0x1140, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 16);
        let mut zb = [0xAAu8; 16];
        mem.read_bytes(0x1140, &mut zb).unwrap();
        assert!(zb.iter().all(|&x| x == 0));
        mem.write_bytes(0x1140, &[0xFFu8; 16]).unwrap();
        let req = SyscallRequest::new(NR_READ, [zf, 0x1140, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 16);
        mem.write_bytes(0x1160, b"abc").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [zf, 0x1160, 3, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 3);

        // /dev/urandom: duas aberturas -> sequências diferentes e não-zero.
        mem.write_bytes(0x1220, b"/dev/urandom\0").unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1220, 0, 0, 0, 0]);
        let u1 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_READ, [u1, 0x1170, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);
        let mut r1 = [0u8; 8];
        mem.read_bytes(0x1170, &mut r1).unwrap();
        assert_ne!(r1, [0u8; 8]);
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1220, 0, 0, 0, 0]);
        let u2 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_READ, [u2, 0x1180, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);
        let mut r2 = [0u8; 8];
        mem.read_bytes(0x1180, &mut r2).unwrap();
        assert_ne!(r1, r2);
    }
    #[test]
    fn futex_pi_lock_unlock_handoff_trylock_and_owner_died() {
        let (mut k, mut mem) = setup();
        k.bind_clone(1001, tid(2));
        k.bind_clone(1002, tid(3));
        let mut c = ctx();
        let word = |m: &GuestMemory| m.read_u32(0x1000).unwrap();
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 134, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(word(&mem), 1000);
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 134, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EDEADLK as i64)
        );
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 136, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 134, 0, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(2), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1001)
            }
        );
        assert_eq!(word(&mem), 1000 | FUTEX_WAITERS);
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 135, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()),
            -(EPERM as i64)
        );
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 135, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(word(&mem), 1001);
        assert_eq!(k.take_wake_requests(), vec![tid(2)]);
        assert_eq!(k.take_pending_x0(tid(2)), Some(0));
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 135, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(word(&mem), 0);
        let req = SyscallRequest::new(NR_FUTEX, [0x1000, 135, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
        // dono morre
        mem.map_zeroed(0x2000, 0x3000, PageProtection::READ_WRITE)
            .unwrap();
        let head = 0x2000u64;
        let entry = 0x2100u64;
        mem.write_bytes(head, &entry.to_le_bytes()).unwrap();
        mem.write_bytes(head + 8, &8i64.to_le_bytes()).unwrap();
        mem.write_bytes(head + 16, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(entry, &head.to_le_bytes()).unwrap();
        mem.write_bytes(entry + 8, &1002u32.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_SET_ROBUST_LIST, [head, 24, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(3), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_GET_ROBUST_LIST, [0, 0x2200, 0x2208, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(3), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x2200).unwrap(), head);
        assert_eq!(mem.read_u64(0x2208).unwrap(), 24);
        let req = SyscallRequest::new(NR_EXIT, [0; 6]);
        assert_eq!(
            k.syscall(tid(3), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Exit { code: 0 }
        );
        assert_eq!(
            mem.read_u32(entry + 8).unwrap() & FUTEX_OWNER_DIED,
            FUTEX_OWNER_DIED
        );
        assert_eq!(mem.read_u32(entry + 8).unwrap() & FUTEX_TID_MASK, 1002);
        let req = SyscallRequest::new(NR_FUTEX, [entry + 8, 134, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EOWNERDEAD as i64)
        );
        assert_eq!(mem.read_u32(entry + 8).unwrap(), 1000);
    }
    #[test]
    fn inet_stream_and_udp_loopback_bind_connect_accept() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // sockaddr_in em 0x1000: familia 2, porta BE, ip BE.
        let put_in = |mem: &mut GuestMemory, at: u64, ip: u32, port: u16| {
            let mut b = [0u8; 16];
            b[0..2].copy_from_slice(&2u16.to_le_bytes());
            b[2..4].copy_from_slice(&port.to_be_bytes());
            b[4..8].copy_from_slice(&ip.to_be_bytes());
            mem.write_bytes(at, &b).unwrap();
        };
        // socket(AF_INET, SOCK_STREAM, 6) -> fd 3; bind 127.0.0.1:0; listen.
        let req = SyscallRequest::new(NR_SOCKET, [2, 1, 6, 0, 0, 0]);
        let srv = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        put_in(&mut mem, 0x1000, 0x7F00_0001, 0);
        let req = SyscallRequest::new(NR_BIND, [srv, 0x1000, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_LISTEN, [srv, 4, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        mem.write_bytes(0x1020, &16u32.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_GETSOCKNAME, [srv, 0x1040, 0x1020, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let mut sb = [0u8; 16];
        mem.read_bytes(0x1040, &mut sb).unwrap();
        let sport = u16::from_be_bytes([sb[2], sb[3]]);
        assert!(sport >= 49152);
        assert_eq!(&sb[4..8], &0x7F00_0001u32.to_be_bytes());
        // cliente connect; accept bloqueante nao necessario (backlog).
        let req = SyscallRequest::new(NR_SOCKET, [2, 1, 6, 0, 0, 0]);
        let cli = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        put_in(&mut mem, 0x1000, 0x7F00_0001, sport);
        let req = SyscallRequest::new(NR_CONNECT, [cli, 0x1000, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_ACCEPT, [srv, 0, 0, 0, 0, 0]);
        let acc = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(acc >= 5);
        mem.write_bytes(0x1100, b"hi").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [cli, 0x1100, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let req = SyscallRequest::new(NR_READ, [acc, 0x1110, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        // bind duplicado (mesma porta) -> EADDRINUSE; connect sem listener -> ECONNREFUSED.
        let req = SyscallRequest::new(NR_SOCKET, [2, 2, 17, 0, 0, 0]);
        let u = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_BIND, [u, 0x1000, 16, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EADDRINUSE as i64)
        );
        // UDP: u autobind no sendto; srv2 bound recebe com remetente.
        let req = SyscallRequest::new(NR_SOCKET, [2, 2, 17, 0, 0, 0]);
        let u2 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        put_in(&mut mem, 0x1000, 0x7F00_0001, 0);
        let req = SyscallRequest::new(NR_BIND, [u2, 0x1000, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        mem.write_bytes(0x1020, &16u32.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_GETSOCKNAME, [u2, 0x1040, 0x1020, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        mem.read_bytes(0x1040, &mut sb).unwrap();
        let uport = u16::from_be_bytes([sb[2], sb[3]]);
        put_in(&mut mem, 0x1000, 0x7F00_0001, uport);
        mem.write_bytes(0x1100, b"xy").unwrap();
        let req = SyscallRequest::new(NR_SENDTO, [u, 0x1100, 2, 0, 0x1000, 16]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        mem.write_bytes(0x1020, &16u32.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RECVFROM, [u2, 0x1120, 8, 0, 0x1060, 0x1020]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        mem.read_bytes(0x1060, &mut sb).unwrap();
        assert_eq!(&sb[4..8], &0x7F00_0001u32.to_be_bytes());
        let sport2 = u16::from_be_bytes([sb[2], sb[3]]);
        assert!(sport2 >= 49152 && sport2 != uport);
    }

    #[test]
    fn job_control_stop_cont_wait4_and_sigkill_stopped_child() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        c.pc = 0x4000;
        c.sp = 0x80F00;
        // fork: filho 1001 (real tid(2)).
        let req = SyscallRequest::new(NR_CLONE, [17, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        k.take_pending_clones();
        k.bind_clone(1001, tid(2));
        let mut child_c = ctx();
        let mut child_mem = mem.snapshot();
        // wait4(WUNTRACED) bloqueante do pai.
        let req = SyscallRequest::new(NR_WAIT4, [1001, 0x1200, 2, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        // Filho para a si mesmo (kill(1001, SIGSTOP)): ok(0), pedido Stop, pai
        // acordado com x0=1001 e status de parada (19<<8)|0x7f.
        let req = SyscallRequest::new(NR_KILL, [1001, 19, 0, 0, 0, 0]);
        assert_eq!(
            ret(k
                .syscall(tid(2), req, &mut child_c, &mut child_mem)
                .unwrap()),
            0
        );
        assert_eq!(k.take_job_requests(), vec![JobRequest::Stop(1001)]);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(1001));
        let writes = k.take_pending_writes(tid(1));
        assert_eq!(writes.len(), 1);
        let st = u32::from_le_bytes(writes[0].1[..4].try_into().unwrap());
        assert_eq!(st, (19 << 8) | 0x7f);
        mem.write_bytes(writes[0].0, &writes[0].1).unwrap();
        // Pai manda SIGCONT: pedido Resume; wait4(WCONTINUED) devolve 0xffff.
        let req = SyscallRequest::new(NR_KILL, [1001, 18, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(k.take_job_requests(), vec![JobRequest::Resume(1001)]);
        let req = SyscallRequest::new(NR_WAIT4, [1001, 0x1200, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        assert_eq!(mem.read_u32(0x1200).unwrap(), 0xffff);
        // Filho sai 5: wait4(0) pega o status de saída.
        let req = SyscallRequest::new(NR_EXIT, [5, 0, 0, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(2), req, &mut child_c, &mut child_mem)
                .unwrap(),
            SyscallDisposition::Exit { code: 5 }
        );
        let req = SyscallRequest::new(NR_WAIT4, [1001, 0x1200, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        assert_eq!(mem.read_u32(0x1200).unwrap(), 5 << 8);

        // Segundo filho 1002: para (WUNTRACED) e é morto com SIGKILL.
        let req = SyscallRequest::new(NR_CLONE, [17, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1002);
        k.take_pending_clones();
        k.bind_clone(1002, tid(3));
        let mut c2 = ctx();
        let mut m2 = mem.snapshot();
        let req = SyscallRequest::new(NR_WAIT4, [1002, 0x1200, 2, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        let req = SyscallRequest::new(NR_KILL, [1002, 19, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(3), req, &mut c2, &mut m2).unwrap()), 0);
        k.take_job_requests();
        let _ = k.take_wake_requests();
        let _ = k.take_pending_x0(tid(1));
        let _ = k.take_pending_writes(tid(1));
        // Pai envia SIGKILL ao filho parado: fica pendente + wake.
        let req = SyscallRequest::new(NR_KILL, [1002, 9, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(k.take_wake_requests(), vec![tid(3)]);
        // Pump entrega o pendente: SIGKILL default termina.
        let mut c3 = ctx();
        assert_eq!(
            k.try_deliver_pending(tid(3), &mut c3, &mut m2),
            Some(SigDelivery::Terminate(9))
        );
        let req = SyscallRequest::new(NR_WAIT4, [1002, 0x1200, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1002);
        assert_eq!(mem.read_u32(0x1200).unwrap(), 9);
    }

    #[test]
    fn memory_fault_delivers_sigsegv_with_siginfo_or_terminates() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        c.pc = 0x12340;
        c.sp = 0x5200;
        // Mapeia uma página RO para o fault de permissão.
        mem.map_zeroed(0x2000, PAGE_SIZE, PageProtection::READ)
            .unwrap();
        // Pilha para o frame de sinal (0x1400 bytes) com ucontext.
        mem.map_zeroed(0x3000, 0x3000, PageProtection::READ_WRITE)
            .unwrap();
        // Sem handler: SIG_DFL termina pelo sinal e registra o evento.
        let mut ctx2 = c.clone();
        let action = k.handle_memory_fault(tid(1), 0x9000, false, &mut ctx2, &mut mem);
        assert_eq!(action, MemoryFaultAction::Terminated);
        assert_eq!(k.terminated_by_signal, Some((1000, 11)));
        // Instala handler SA_SIGINFO (flags=4) em 0x4000.
        mem.write_bytes(0x1000, &0x4000u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1008, &4u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1010, &0u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [11, 0x1000, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // Leitura em endereço não mapeado -> MAPERR(1), si_addr no siginfo.
        let saved_pc = c.pc;
        let action = k.handle_memory_fault(tid(1), 0x9000, false, &mut c, &mut mem);
        assert_eq!(action, MemoryFaultAction::Handled);
        assert_eq!(c.pc, 0x4000);
        assert_eq!(c.x[0], 11);
        let info = c.sp + 0x180;
        assert_eq!(mem.read_u32(info).unwrap(), 11);
        assert_eq!(mem.read_u32(info + 8).unwrap() as i32, 1);
        assert_eq!(mem.read_u64(info + 16).unwrap(), 0x9000);
        // ucontext_t no frame: uc_mcontext (offset 176): fault_address,
        // regs[0..31], sp, pc, pstate; fpsimd_context em __reserved.
        let uc = c.sp + 0x200;
        let mc = uc + 176;
        assert_eq!(mem.read_u64(mc).unwrap(), 0x9000);
        assert_eq!(mem.read_u64(mc + 264).unwrap(), saved_pc);
        assert_eq!(mem.read_u64(mc + 256).unwrap(), 0x5200);
        assert_eq!(mem.read_u32(mc + 288).unwrap(), 0x4650_8001);
        assert_eq!(mem.read_u32(mc + 292).unwrap(), 0x210);
        // Handler altera regs[0] e pc+=4; rt_sigreturn restaura do ucontext.
        mem.write_u64(mc + 8, 0xABC).unwrap();
        mem.write_u64(mc + 264, saved_pc + 4).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGRETURN, [0; 6]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            0xABC
        );
        assert_eq!(c.pc, saved_pc + 4);
        assert_eq!(c.x[0], 0xABC);
        assert_eq!(c.sp, 0x5200);
        // Escrita em página mapeada RO -> ACCERR(2).
        let mut c2 = ctx();
        c2.pc = 0x12340;
        c2.sp = 0x5200;
        let action = k.handle_memory_fault(tid(1), 0x2018, true, &mut c2, &mut mem);
        assert_eq!(action, MemoryFaultAction::Handled);
        assert_eq!(mem.read_u32(c2.sp + 0x180).unwrap(), 11);
        assert_eq!(mem.read_u32(c2.sp + 0x180 + 8).unwrap() as i32, 2);
        assert_eq!(mem.read_u64(c2.sp + 0x180 + 16).unwrap(), 0x2018);
    }

    #[test]
    fn vfs_write_ops_mkdir_rename_unlink_truncate_append() {
        let (k, mut mem) = setup();
        let root = temp_sysroot("vfs-write");
        let mut k = k.with_sysroot(&root);
        let mut c = ctx();
        let place = |mem: &mut GuestMemory, addr: u64, s: &[u8]| {
            mem.write_bytes(addr, s).unwrap();
            mem.write_bytes(addr + s.len() as u64, &[0]).unwrap();
        };
        place(&mut mem, 0x1100, b"/dir");
        place(&mut mem, 0x1120, b"/dir/f");
        place(&mut mem, 0x1140, b"/dir/g");
        let at_fdcwd = (-100i64) as u64;
        // mkdirat + EEXIST.
        let req = SyscallRequest::new(NR_MKDIRAT, [at_fdcwd, 0x1100, 0o755, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_MKDIRAT, [at_fdcwd, 0x1100, 0o755, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EEXIST as i64)
        );
        // openat O_RDWR|O_CREAT|O_TRUNC.
        let flags = 2 | 0o100 | 0o1000;
        let req = SyscallRequest::new(NR_OPENAT, [at_fdcwd, 0x1120, flags, 0o644, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd >= 3);
        mem.write_bytes(0x1200, b"hello").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [fd, 0x1200, 5, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 5);
        // ftruncate(3) + leitura.
        let req = SyscallRequest::new(NR_FTRUNCATE, [fd, 3, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_LSEEK, [fd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_READ, [fd, 0x1300, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 3);
        let mut b = [0u8; 4];
        mem.read_bytes(0x1300, &mut b).unwrap();
        assert_eq!(&b[..3], b"hel");
        let req = SyscallRequest::new(NR_FSYNC, [fd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_CLOSE, [fd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // O_APPEND em nova abertura.
        let req = SyscallRequest::new(NR_OPENAT, [at_fdcwd, 0x1120, 1 | 0o2000, 0, 0, 0]);
        let fd2 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        mem.write_bytes(0x1210, b"!").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [fd2, 0x1210, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        let req = SyscallRequest::new(NR_CLOSE, [fd2, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(std::fs::read(root.join("dir").join("f")).unwrap(), b"hel!");
        // renameat + unlinkat (arquivo, ENOENT, AT_REMOVEDIR).
        let req = SyscallRequest::new(NR_RENAMEAT, [at_fdcwd, 0x1120, at_fdcwd, 0x1140, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert!(!root.join("dir").join("f").exists());
        assert_eq!(std::fs::read(root.join("dir").join("g")).unwrap(), b"hel!");
        let req = SyscallRequest::new(NR_UNLINKAT, [at_fdcwd, 0x1140, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_UNLINKAT, [at_fdcwd, 0x1140, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ENOENT as i64)
        );
        let req = SyscallRequest::new(NR_UNLINKAT, [at_fdcwd, 0x1100, 0x200, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert!(!root.join("dir").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fd_tables_per_process_cloexec_fork_isolation_and_exit_close() {
        let root = temp_sysroot("fdtable");
        std::fs::write(root.join("f"), b"abcdefgh").unwrap();
        let (k, mut mem) = setup();
        let mut k = k.with_sysroot(&root);
        let mut c = ctx();
        mem.write_bytes(0x1100, b"/f\0").unwrap();
        let at = (-100i64) as u64;
        // openat O_CLOEXEC -> fd 3; F_GETFD=1, F_SETFD 0, F_GETFD=0.
        let req = SyscallRequest::new(NR_OPENAT, [at, 0x1100, O_CLOEXEC, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert_eq!(fd, 3);
        let getfd =
            |k: &mut MinimalKernel, c: &mut GuestCpuContext, mem: &mut GuestMemory, fd: u64| {
                let req = SyscallRequest::new(NR_FCNTL, [fd, 1, 0, 0, 0, 0]);
                ret(k.syscall(tid(1), req, c, mem).unwrap())
            };
        assert_eq!(getfd(&mut k, &mut c, &mut mem, fd), 1);
        let req = SyscallRequest::new(NR_FCNTL, [fd, 2, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(getfd(&mut k, &mut c, &mut mem, fd), 0);
        // dup3 O_CLOEXEC liga; dup3 sem flags limpa; F_DUPFD_CLOEXEC liga.
        let req = SyscallRequest::new(NR_DUP3, [fd, 8, O_CLOEXEC, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);
        assert_eq!(getfd(&mut k, &mut c, &mut mem, 8), 1);
        let req = SyscallRequest::new(NR_DUP3, [fd, 9, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 9);
        assert_eq!(getfd(&mut k, &mut c, &mut mem, 9), 0);
        let req = SyscallRequest::new(NR_FCNTL, [fd, 1030, 0, 0, 0, 0]);
        let dfd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert_eq!(getfd(&mut k, &mut c, &mut mem, dfd), 1);
        // pipe2 -> fds vizinhos; fork + filho fecha/le/escreve/sai.
        let req = SyscallRequest::new(NR_PIPE2, [0x1120, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let rfd = mem.read_u32(0x1120).unwrap() as u64;
        let wfd = mem.read_u32(0x1124).unwrap() as u64;
        let req = SyscallRequest::new(NR_CLONE, [17, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        k.take_pending_clones();
        k.bind_clone(1001, tid(2));
        let mut cc = ctx();
        let mut cm = mem.snapshot();
        // Filho fecha o fd 3 herdado e o leitor do pipe: não afeta o pai.
        let req = SyscallRequest::new(NR_CLOSE, [3, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut cc, &mut cm).unwrap()), 0);
        let req = SyscallRequest::new(NR_CLOSE, [rfd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut cc, &mut cm).unwrap()), 0);
        // Ler fd fechado no filho dá EBADF (tabela própria do filho).
        let req = SyscallRequest::new(NR_READ, [rfd, 0x1200, 1, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(2), req, &mut cc, &mut cm).unwrap()),
            -(EBADF as i64)
        );
        cm.write_bytes(0x1300, b"z").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [wfd, 0x1300, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut cc, &mut cm).unwrap()), 1);
        // Febre o write end herdado antes: o exit do filho derruba o último.
        let req = SyscallRequest::new(NR_CLOSE, [wfd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_EXIT_GROUP, [7, 0, 0, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(2), req, &mut cc, &mut cm).unwrap(),
            SyscallDisposition::Exit { code: 7 }
        ));
        // Pai ainda tem o fd 3 (CLOEXEC) e lê "z" + EOF do pipe.
        assert_eq!(getfd(&mut k, &mut c, &mut mem, 3), 0);
        let req = SyscallRequest::new(NR_READ, [rfd, 0x1200, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        let mut b = [0u8; 1];
        mem.read_bytes(0x1200, &mut b).unwrap();
        assert_eq!(&b, b"z");
        let req = SyscallRequest::new(NR_READ, [rfd, 0x1200, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // wait4 coleta o filho (WNOHANG).
        let req = SyscallRequest::new(NR_WAIT4, [1001, 0x1240, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        assert_eq!(mem.read_u32(0x1240).unwrap(), 7 << 8);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proc_self_exe_cmdline_status_are_per_process() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // Processo filho 1001 ligado a tid real 2, com cmdline/exe próprios.
        k.proc_cmdline
            .insert(1001, b"/system/bin/child.elf\0arg1\0".to_vec());
        k.proc_exe.insert(1001, "/system/bin/child.elf".to_string());
        k.thread_pid.insert(1001, 1001);
        k.processes.insert(1001, ProcInfo { parent: 1000 });
        k.bind_clone(1001, tid(2));
        let at = (-100i64) as u64;

        // Filho: /proc/self/cmdline próprio.
        mem.write_bytes(0x1100, b"/proc/self/cmdline\0").unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [at, 0x1100, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_READ, [fd, 0x1200, 64, 0, 0, 0]);
        let n = ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()) as usize;
        let mut got = vec![0u8; n];
        mem.read_bytes(0x1200, &mut got).unwrap();
        assert_eq!(got, b"/system/bin/child.elf\0arg1\0");
        // Filho: /proc/self/exe próprio via readlinkat.
        mem.write_bytes(0x1100, b"/proc/self/exe\0").unwrap();
        let req = SyscallRequest::new(NR_READLINKAT, [at, 0x1100, 0x1300, 64, 0, 0]);
        let n = ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()) as usize;
        let mut got = vec![0u8; n];
        mem.read_bytes(0x1300, &mut got).unwrap();
        assert_eq!(got, b"/system/bin/child.elf");
        // Filho: status/stat usam o pid dele (1001), não o pid principal.
        let cmd = k
            .synthetic_proc_file("/proc/self/status", &mem)
            .expect("status");
        let text = String::from_utf8_lossy(&cmd);
        assert!(text.contains("Pid:\t1001\n"));
        assert!(text.contains("PPid:\t1000\n"));
        let stat = k
            .synthetic_proc_file("/proc/self/stat", &mem)
            .expect("stat");
        assert!(String::from_utf8_lossy(&stat).starts_with("1001 ("));
        // Processo principal: fallback continua /system/bin/probe + linker64.
        mem.write_bytes(0x1100, b"/proc/self/exe\0").unwrap();
        let req = SyscallRequest::new(NR_READLINKAT, [at, 0x1100, 0x1300, 64, 0, 0]);
        let n = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as usize;
        let mut got = vec![0u8; n];
        mem.read_bytes(0x1300, &mut got).unwrap();
        assert_eq!(got, b"/system/bin/linker64");
        assert_eq!(
            k.synthetic_proc_file("/proc/self/cmdline", &mem),
            Some(b"/system/bin/probe\0".to_vec())
        );
        // Diretórios sintéticos /proc/self/fd e /proc/self/task.
        let fd_entries = k.synthetic_proc_dir("/proc/self/fd").unwrap();
        assert!(fd_entries.iter().any(|(n, _)| n == "0"));
        assert!(fd_entries.iter().any(|(n, _)| n == "2"));
        let task_entries = k.synthetic_proc_dir("/proc/self/task").unwrap();
        assert!(task_entries.iter().any(|(n, _)| n == "1000"));
        assert!(k.synthetic_proc_dir("/proc/self/nope").is_none());
    }

    #[test]
    fn process_state_cwd_umask_rlimit_sigactions_isolated_on_fork() {
        let root = temp_sysroot("procstate");
        std::fs::create_dir_all(root.join("d")).unwrap();
        let (k, mut mem) = setup();
        let mut k = k.with_sysroot(&root);
        let mut c = ctx();
        let mut cc = ctx();
        // Pai: chdir("/d"), umask 077, rlimit NOFILE 300/400, SIGUSR1=0x1234.
        mem.write_bytes(0x1100, b"/d\0").unwrap();
        let req = SyscallRequest::new(NR_CHDIR, [0x1100, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_UMASK, [0o077, 0, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            0o022
        );
        mem.write_bytes(0x1300, &300u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1308, &400u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_SETRLIMIT, [7, 0x1300, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        mem.write_bytes(0x1400, &0x1234u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [10, 0x1400, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // Fork: filho herda cópia e muda tudo.
        let req = SyscallRequest::new(NR_CLONE, [17, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        k.take_pending_clones();
        k.bind_clone(1001, tid(2));
        let mut cm = mem.snapshot();
        // Filho lê cwd herdado.
        let req = SyscallRequest::new(NR_GETCWD, [0x1200, 32, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut cc, &mut cm).unwrap()), 3);
        let mut buf = [0u8; 3];
        cm.read_bytes(0x1200, &mut buf).unwrap();
        assert_eq!(&buf[..2], b"/d");
        // Filho muda cwd, umask, rlimit e handler.
        cm.write_bytes(0x1100, b"/\0").unwrap();
        let req = SyscallRequest::new(NR_CHDIR, [0x1100, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut cc, &mut cm).unwrap()), 0);
        let req = SyscallRequest::new(NR_UMASK, [0o022, 0, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(2), req, &mut cc, &mut cm).unwrap()),
            0o077
        );
        cm.write_bytes(0x1300, &100u64.to_le_bytes()).unwrap();
        cm.write_bytes(0x1308, &200u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_SETRLIMIT, [7, 0x1300, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut cc, &mut cm).unwrap()), 0);
        cm.write_bytes(0x1400, &0x9999u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [10, 0x1400, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut cc, &mut cm).unwrap()), 0);
        // Pai intacto: getcwd=/d, umask 077, rlimit 300/400, handler 0x1234.
        let req = SyscallRequest::new(NR_GETCWD, [0x1200, 32, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 3);
        mem.read_bytes(0x1200, &mut buf).unwrap();
        assert_eq!(&buf[..2], b"/d");
        let req = SyscallRequest::new(NR_UMASK, [0o022, 0, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            0o077
        );
        let req = SyscallRequest::new(NR_GETRLIMIT, [7, 0x1300, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1300).unwrap(), 300);
        assert_eq!(mem.read_u64(0x1308).unwrap(), 400);
        mem.write_bytes(0x1440, &[0u8; 32]).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [10, 0, 0x1440, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x1440).unwrap(), 0x1234);
        // Query do handler do filho vê o 0x9999 dele; exec reset é coberto no probe.
        let req = SyscallRequest::new(NR_RT_SIGACTION, [10, 0, 0x1440, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut cc, &mut cm).unwrap()), 0);
        assert_eq!(cm.read_u64(0x1440).unwrap(), 0x9999);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn madvise_msync_mlock_mincore_and_proc_self_fd_open() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        let buf = [0u8; 8];
        mem.write_bytes(0x1100, &buf).unwrap();
        // madvise/msync/mlock em faixa mapeada (0x1000..0x2000) -> 0.
        let req = SyscallRequest::new(NR_MADVISE, [0x1000, 0x1000, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_MADVISE, [0x1000, 0x1000, 99, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
        let req = SyscallRequest::new(NR_MADVISE, [0x9000, 0x1000, 4, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ENOMEM as i64)
        );
        // Reserva PROT_NONE (ainda sem páginas materiais): madvise(MADV_NORMAL)
        // deve ser aceito como no Linux (Unity MemoryManager usa isso no boot).
        let req = SyscallRequest::new(NR_MMAP, [0, 0x200000, 0, 0x22, u64::MAX, 0]);
        let reserved = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert_ne!(reserved, 0);
        let req = SyscallRequest::new(NR_MADVISE, [reserved, 0x200000, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_MPROTECT, [reserved, 0x200000, 3, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_MSYNC, [0x1000, 0x1000, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_MLOCK, [0x1000, 0x1000, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // mincore: página mapeada=1, não mapeada=0.
        let req = SyscallRequest::new(NR_MINCORE, [0x1000, 0x2000, 0x1100, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let mut vec = [0u8; 2];
        mem.read_bytes(0x1100, &mut vec).unwrap();
        assert_eq!(vec, [1, 0]);
        // Abrir /proc/self/fd/N duplica o fd (pipe compartilha o mesmo estado).
        let req = SyscallRequest::new(NR_OPENAT, [(-100i64) as u64, 0x1000, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ENOENT as i64)
        );
        mem.write_bytes(0x1200, b"/dev/zero\0").unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [(-100i64) as u64, 0x1200, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert_eq!(fd, 3);
        mem.write_bytes(0x1210, b"/proc/self/fd/3\0").unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [(-100i64) as u64, 0x1210, 0, 0, 0, 0]);
        let fd2 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert_eq!(fd2, 4);
        for fd in [fd, fd2] {
            let req = SyscallRequest::new(NR_CLOSE, [fd, 0, 0, 0, 0, 0]);
            assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        }
        // dup(1) cria descrição virtual de console: write no fd duplicado
        // continua capturando em stdout (logcat real faz dup(1)).
        let req = SyscallRequest::new(NR_DUP, [1, 0, 0, 0, 0, 0]);
        let out_fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(out_fd >= 3);
        mem.write_bytes(0x1250, b"out").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [out_fd, 0x1250, 3, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 3);
        assert!(k.stdout.ends_with(b"out"));
        let req = SyscallRequest::new(NR_CLOSE, [out_fd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
    }

    #[test]
    fn sigchld_queued_to_parent_handler_on_child_exit() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x2000, 0x6000, PageProtection::ALL).unwrap();
        let mut c = ctx();
        c.sp = 0x7f00;
        // Handler SIGCHLD (17) SA_SIGINFO em 0x4000.
        mem.write_bytes(0x1000, &0x4000u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1008, &4u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1010, &0u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [17, 0x1000, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // Fork + exit do filho: SIGCHLD fica pendente e pede wake do pai.
        let req = SyscallRequest::new(NR_CLONE, [17, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        k.take_pending_clones();
        k.bind_clone(1001, tid(2));
        let mut cc = ctx();
        let mut cm = mem.snapshot();
        let req = SyscallRequest::new(NR_EXIT_GROUP, [5, 0, 0, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(2), req, &mut cc, &mut cm).unwrap(),
            SyscallDisposition::Exit { code: 5 }
        ));
        assert!(k.sig_pending.get(&1000).copied().unwrap_or(0) & (1 << 16) != 0);
        assert!(k.take_wake_requests().contains(&tid(1)));
        let delivery = k.try_deliver_pending(tid(1), &mut c, &mut mem);
        assert_eq!(delivery, Some(SigDelivery::Frame(17)));
        assert_eq!(c.pc, 0x4000);
    }

    #[test]
    fn waitid_siginfo_wnowait_and_wnohang() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        let req = SyscallRequest::new(NR_CLONE, [17, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        k.take_pending_clones();
        k.bind_clone(1001, tid(2));
        let mut cc = ctx();
        let mut cm = mem.snapshot();
        let req = SyscallRequest::new(NR_EXIT_GROUP, [7, 0, 0, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(2), req, &mut cc, &mut cm).unwrap(),
            SyscallDisposition::Exit { code: 7 }
        ));
        // waitid WEXITED|WNOWAIT: preenche siginfo e mantém o filho coletável.
        let req = SyscallRequest::new(NR_WAITID, [1, 1001, 0x1100, 4 | 0x0100_0000, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u32(0x1100).unwrap(), 17);
        assert_eq!(mem.read_u32(0x1108).unwrap(), 1); // CLD_EXITED
        assert_eq!(mem.read_u32(0x1110).unwrap(), 1001);
        assert_eq!(mem.read_u32(0x1118).unwrap(), 7);
        // Ainda disponível para wait4.
        let req = SyscallRequest::new(NR_WAIT4, [1001, 0x1200, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        assert_eq!(mem.read_u32(0x1200).unwrap(), 7 << 8);
        // Sem filhos: ECHILD; options sem WEXITED/WSTOPPED/WCONTINUED: EINVAL.
        let req = SyscallRequest::new(NR_WAITID, [0, 0, 0x1100, 4 | 1, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ECHILD as i64)
        );
        let req = SyscallRequest::new(NR_WAITID, [0, 0, 0x1100, 1, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
    }

    #[test]
    fn memfd_mmap_shared_syncs_on_msync_and_munmap() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        mem.write_bytes(0x1100, b"mf\0").unwrap();
        let req = SyscallRequest::new(NR_MEMFD_CREATE, [0x1100, 0, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        mem.write_bytes(0x1200, b"AAAA").unwrap();
        let req = SyscallRequest::new(NR_PWRITE64, [fd, 0x1200, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        let req = SyscallRequest::new(NR_MMAP, [0, 4096, 3, 1, fd, 0]);
        let addr = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(addr >= MMAP_START);
        let mut got = [0u8; 4];
        mem.read_bytes(addr, &mut got).unwrap();
        assert_eq!(&got, b"AAAA");
        // Escrita no mapeamento é visível ao vivo no memfd, sem msync.
        mem.write_bytes(addr, b"ZZZZ").unwrap();
        let req = SyscallRequest::new(NR_PREAD64, [fd, 0x1210, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        mem.read_bytes(0x1210, &mut got).unwrap();
        assert_eq!(&got, b"ZZZZ");
        // /proc/self/maps nomeia o mapeamento do memfd.
        mem.write_bytes(0x1400, b"/proc/self/maps\0").unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x1400, 0, 0, 0, 0]);
        let mfd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(mfd >= 3);
        let req = SyscallRequest::new(NR_READ, [mfd, 0x1500, 0x900, 0, 0, 0]);
        let mn = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as usize;
        let mut maps = vec![0u8; mn];
        mem.read_bytes(0x1500, &mut maps).unwrap();
        let maps = String::from_utf8_lossy(&maps);
        assert!(maps.contains("/memfd:mf (deleted)"), "{maps}");
        let req = SyscallRequest::new(NR_CLOSE, [mfd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_MSYNC, [addr, 4096, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // Escrita pendente + munmap -> sincroniza.
        mem.write_bytes(addr, b"YYYY").unwrap();
        let req = SyscallRequest::new(NR_MUNMAP, [addr, 4096, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_PREAD64, [fd, 0x1220, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        mem.read_bytes(0x1220, &mut got).unwrap();
        assert_eq!(&got, b"YYYY");
        // MAP_PRIVATE não sincroniza de volta.
        let req = SyscallRequest::new(NR_MMAP, [0, 4096, 3, 2, fd, 0]);
        let paddr = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        mem.write_bytes(paddr, b"XXXX").unwrap();
        let req = SyscallRequest::new(NR_MUNMAP, [paddr, 4096, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_PREAD64, [fd, 0x1230, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        mem.read_bytes(0x1230, &mut got).unwrap();
        assert_eq!(&got, b"YYYY");
    }

    #[test]
    fn property_service_message_updates_store_for_new_maps() {
        let (mut k, _mem) = setup();
        let mut msg = vec![0u8; 128];
        msg[0..4].copy_from_slice(&1u32.to_le_bytes());
        msg[4..4 + 12].copy_from_slice(b"persist.test");
        msg[36..36 + 2].copy_from_slice(b"v1");
        k.handle_property_service_message(&msg);
        assert!(k
            .properties
            .iter()
            .any(|(n, v)| n == "persist.test" && v == "v1"));
        let area = k
            .property_file("/dev/__properties__/u:object_r:system_prop:s0")
            .unwrap();
        assert!(area.windows(2).any(|w| w == b"v1"));
        // Update de valor existente.
        let mut msg2 = msg.clone();
        msg2[36..36 + 2].copy_from_slice(b"v2");
        k.handle_property_service_message(&msg2);
        assert!(k
            .properties
            .iter()
            .any(|(n, v)| n == "persist.test" && v == "v2"));
        // Tipo errado/mensagem curta ignorados.
        let mut bad = msg2.clone();
        bad[0..4].copy_from_slice(&9u32.to_le_bytes());
        k.handle_property_service_message(&bad);
        assert!(k
            .properties
            .iter()
            .any(|(n, v)| n == "persist.test" && v == "v2"));
        k.handle_property_service_message(&[1, 2, 3]);
    }

    #[test]
    fn property_service_live_update_patches_mapped_readonly_area() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        mem.map_zeroed(0x2000, 0x2000, PageProtection::READ_WRITE)
            .unwrap();
        let ctx_path = format!("/dev/__properties__/{SYNTH_PROP_CONTEXT}\0");
        mem.write_bytes(0x2100, ctx_path.as_bytes()).unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x2100, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd >= 3);
        // MAP_SHARED, PROT_READ (como o bionic mapeia a área de propriedades).
        let req = SyscallRequest::new(NR_MMAP, [0, PROP_AREA_FILE_SIZE as u64, 1, 1, fd, 0]);
        let addr = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(addr >= MMAP_START);
        assert_eq!(mem.protection(addr), Some(PageProtection::READ));
        // Update via property service: gera escritas forçadas para o mapeamento.
        let mut msg = vec![0u8; 128];
        msg[0..4].copy_from_slice(&1u32.to_le_bytes());
        msg[4..4 + 15].copy_from_slice(b"persist.hb.live");
        msg[36..36 + 2].copy_from_slice(b"v1");
        k.handle_property_service_message(&msg);
        let writes = k.take_forced_writes(tid(1));
        assert!(!writes.is_empty());
        for (waddr, bytes) in writes {
            mem.write_bytes_force(waddr, &bytes).unwrap();
        }
        let mut area = vec![0u8; PROP_AREA_FILE_SIZE];
        mem.read_bytes(addr, &mut area).unwrap();
        assert!(area.windows(15).any(|w| w == b"persist.hb.live"));
        // O mapeamento continua somente-leitura para o guest.
        assert!(mem.write_bytes(addr, &[0]).is_err());
    }

    #[test]
    fn logd_virtual_captures_android_log_datagrams() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        // socket(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC, 0) -> fd.
        let req = SyscallRequest::new(NR_SOCKET, [1, 2 | 0x80000, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap());
        assert!(fd >= 3);
        // sockaddr_un "/dev/socket/logdw" em 0x1200.
        let path = b"/dev/socket/logdw";
        mem.write_bytes(0x1200, &1u16.to_le_bytes()).unwrap();
        mem.write_bytes(0x1202, path).unwrap();
        mem.write_bytes(0x1202 + path.len() as u64, &[0]).unwrap();
        let req = SyscallRequest::new(
            NR_CONNECT,
            [fd as u64, 0x1200, (2 + path.len() + 1) as u64, 0, 0, 0],
        );
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // write() no socket conectado: datagrama de log (cabeçalho + tag + msg).
        let mut msg = vec![
            0u8, 0xe8, 0x03, 0x11, 0x22, 0x33, 0x44, 0x55, 0x0a, 0x00, 0x00, 0x05,
        ];
        msg.extend_from_slice(b"hbtag\0hello\0");
        mem.write_bytes(0x1300, &msg).unwrap();
        let req = SyscallRequest::new(NR_WRITE, [fd as u64, 0x1300, msg.len() as u64, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            msg.len() as i64
        );
        assert_eq!(k.android_log_raw.len(), 1);
        assert_eq!(k.android_logs.len(), 1);
        let log = &k.android_logs[0];
        assert_eq!(log.id, 0);
        assert_eq!(log.priority, 5);
        assert_eq!(log.pid, 1000);
        assert_eq!(log.sec, 0x4433_2211);
        assert_eq!(log.nsec, 0x0000_0a55);
        assert_eq!(log.tag, "hbtag");
        assert_eq!(log.message, "hello");
        // sendto explícito para /dev/socket/logdw também captura.
        mem.write_bytes(0x1400, &msg).unwrap();
        let req = SyscallRequest::new(
            NR_SENDTO,
            [fd as u64, 0x1400, msg.len() as u64, 0, 0x1200, 20],
        );
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            msg.len() as i64
        );
        assert_eq!(k.android_logs.len(), 2);
        // Cliente leitor /dev/socket/logdr (SOCK_SEQPACKET=5): comando
        // dumpAndClose lids=0 devolve um frame log_msg por entrada.
        let req = SyscallRequest::new(NR_SOCKET, [1, 5, 0, 0, 0, 0]);
        let fd2 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd2 >= 3);
        let lpath = b"/dev/socket/logdr";
        mem.write_bytes(0x1800, &1u16.to_le_bytes()).unwrap();
        mem.write_bytes(0x1802, lpath).unwrap();
        mem.write_bytes(0x1802 + lpath.len() as u64, &[0]).unwrap();
        let req = SyscallRequest::new(
            NR_CONNECT,
            [fd2, 0x1800, (2 + lpath.len() + 1) as u64, 0, 0, 0],
        );
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let cmd = b"dumpAndClose lids=0 tail=10";
        mem.write_bytes(0x1840, cmd).unwrap();
        let req = SyscallRequest::new(NR_WRITE, [fd2, 0x1840, cmd.len() as u64, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            cmd.len() as i64
        );
        for expected in ["hello", "hello"] {
            let req = SyscallRequest::new(NR_READ, [fd2, 0x1900, 256, 0, 0, 0]);
            let n = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as usize;
            assert!(n > 32);
            let mut frame = vec![0u8; n];
            mem.read_bytes(0x1900, &mut frame).unwrap();
            assert_eq!(u16::from_le_bytes([frame[0], frame[1]]) as usize, n - 28);
            assert_eq!(u16::from_le_bytes([frame[2], frame[3]]), 28);
            assert_eq!(
                u32::from_le_bytes(frame[12..16].try_into().unwrap()),
                0x4433_2211
            );
            assert_eq!(frame[28], 5);
            assert_eq!(&frame[29..34], b"hbtag");
            assert_eq!(&frame[35..35 + expected.len()], expected.as_bytes());
        }
        let req = SyscallRequest::new(NR_READ, [fd2, 0x1900, 256, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // Cliente stream (SOCK_NONBLOCK): comando "stream" mantém o canal
        // aberto; drena os existentes, EAGAIN quando vazio, e recebe novos
        // logs empurrados por record_android_log.
        let req = SyscallRequest::new(NR_SOCKET, [1, 5 | O_NONBLOCK, 0, 0, 0, 0]);
        let fd3 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd3 >= 3);
        let req = SyscallRequest::new(
            NR_CONNECT,
            [fd3, 0x1800, (2 + lpath.len() + 1) as u64, 0, 0, 0],
        );
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let scmd = b"stream lids=0";
        mem.write_bytes(0x1840, scmd).unwrap();
        let req = SyscallRequest::new(NR_WRITE, [fd3, 0x1840, scmd.len() as u64, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            scmd.len() as i64
        );
        for _ in 0..2 {
            let req = SyscallRequest::new(NR_READ, [fd3, 0x1900, 256, 0, 0, 0]);
            assert!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) > 32);
        }
        let req = SyscallRequest::new(NR_READ, [fd3, 0x1900, 256, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );
        // Novo log no logdw: stream recebe o frame.
        let mut msg2 = vec![0u8, 0xe8, 0x03, 0x11, 0x11, 0x11, 0x11, 0x00, 0, 0, 0, 4];
        msg2.extend_from_slice(b"hbs2\0world\0");
        mem.write_bytes(0x1a00, &msg2).unwrap();
        let req = SyscallRequest::new(NR_WRITE, [fd as u64, 0x1a00, msg2.len() as u64, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            msg2.len() as i64
        );
        let req = SyscallRequest::new(NR_READ, [fd3, 0x1900, 256, 0, 0, 0]);
        let n = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as usize;
        assert!(n > 32);
        let mut frame = vec![0u8; n];
        mem.read_bytes(0x1900, &mut frame).unwrap();
        assert_eq!(&frame[34..39], b"world");
        let req = SyscallRequest::new(NR_CLOSE, [fd3, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
    }

    #[test]
    fn fork_children_get_independent_mm_arenas() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        c.pc = 0x4000;
        c.sp = 0x80F00;
        // Fork-like clone: filho = pid lógico 1001.
        let req = SyscallRequest::new(NR_CLONE, [17, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        k.take_pending_clones();
        k.bind_clone(1001, tid(2));
        let mut child_mem = mem.snapshot();
        // Pai faz dois mmaps: arena do pai avança MMAP_START, +PAGE.
        let req = SyscallRequest::new(NR_MMAP, [0, 0x1000, 3, 0x22, u64::MAX, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            MMAP_START as i64
        );
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            (MMAP_START + PAGE_SIZE) as i64
        );
        // O primeiro mmap do filho usa a arena dele (não a do pai).
        assert_eq!(
            ret(k.syscall(tid(2), req, &mut c, &mut child_mem).unwrap()),
            MMAP_START as i64
        );
        // brk também é por processo.
        let req = SyscallRequest::new(NR_BRK, [0x2000_0000, 0, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(2), req, &mut c, &mut child_mem).unwrap()),
            0x2000_0000
        );
        assert_eq!(k.brk_of(1001), 0x2000_0000);
        assert_eq!(k.brk_of(1000), 0);
    }

    #[test]
    fn fork_like_clone_wait4_blocking_wnohang_and_echild() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        c.pc = 0x4000;
        c.sp = 0x80F00;
        // clone fork-like: flags SIGCHLD|CHILD_SETTID|CHILD_CLEARTID, stack 0.
        let flags = 17u64 | 0x0100_0000 | 0x0020_0000;
        let req = SyscallRequest::new(NR_CLONE, [flags, 0, 0, 0, 0x1100, 0]);
        let child_pid = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap());
        assert_eq!(child_pid, 1001);
        assert_eq!(mem.read_u32(0x1100).unwrap(), 1001);
        let reqs = k.take_pending_clones();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].logical_tid, 1001);
        assert_eq!(reqs[0].context.x0(), 0);
        assert_eq!(reqs[0].context.sp, 0x80F00);
        assert_eq!(reqs[0].context.pc, 0x4000);
        k.bind_clone(1001, tid(2));
        // getpid do filho = seu pid; getppid = 1000; da main = 1000/1.
        let req = SyscallRequest::new(NR_GETPID, [0; 6]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 1001);
        let req = SyscallRequest::new(NR_GETPPID, [0; 6]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 1000);
        let req = SyscallRequest::new(NR_GETPPID, [0; 6]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        // wait4(WNOHANG) sem filho sair -> 0.
        let req = SyscallRequest::new(NR_WAIT4, [1001, 0x1200, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // wait4 bloqueante da main -> Block token 1000 (pid logico da main).
        let req = SyscallRequest::new(NR_WAIT4, [1001, 0x1200, 0, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        // Filho sai com 7: acorda o pai com x0=1001 e status 7<<8.
        let req = SyscallRequest::new(NR_EXIT, [7, 0, 0, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(2), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Exit { code: 7 }
        );
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(1001));
        // Status vai pela fila de escritas do pai (outro processo/memoria).
        let writes = k.take_pending_writes(tid(1));
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, 0x1200);
        assert_eq!(
            u32::from_le_bytes(writes[0].1[..4].try_into().unwrap()),
            7 << 8
        );
        assert_eq!(mem.read_u32(0x1200).unwrap(), 0);
        mem.write_bytes(writes[0].0, &writes[0].1).unwrap();
        assert_eq!(mem.read_u32(0x1200).unwrap(), 7 << 8);
        // wait4 repetido -> ECHILD.
        let req = SyscallRequest::new(NR_WAIT4, [1001, 0x1200, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ECHILD as i64)
        );
        // wait4(-1, WNOHANG) sem filhos -> ECHILD.
        let req = SyscallRequest::new(NR_WAIT4, [u64::MAX, 0x1200, 1, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ECHILD as i64)
        );
    }

    #[test]
    fn sigpipe_handler_ignore_and_fatal_default_delivery() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x7F000, 0x2000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        c.pc = 0x12340;
        c.sp = 0x80F00;
        // Handler de SIGPIPE (13) em 0x4000.
        mem.write_bytes(0x1000, &0x4000u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1008, &0u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1010, &0u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [13, 0x1000, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // pipe2 -> fds 3,4; fecha a leitura; write -> handler (x0=13) com o
        // frame salvando x0=-EPIPE; rt_sigreturn devolve -EPIPE.
        let req = SyscallRequest::new(NR_PIPE2, [0x1100, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (rfd, wfd) = (
            mem.read_u32(0x1100).unwrap() as u64,
            mem.read_u32(0x1104).unwrap() as u64,
        );
        let req = SyscallRequest::new(NR_CLOSE, [rfd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        mem.write_bytes(0x1200, &[0x41u8]).unwrap();
        let req = SyscallRequest::new(NR_WRITE, [wfd, 0x1200, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 13);
        assert_eq!(c.pc, 0x4000);
        let req = SyscallRequest::new(NR_RT_SIGRETURN, [0; 6]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EPIPE as i64)
        );
        assert_eq!(c.pc, 0x12340);
        // SIG_IGN (handler=1): write devolve -EPIPE sem entregar.
        mem.write_bytes(0x1000, &1u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [13, 0x1000, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_WRITE, [wfd, 0x1200, 1, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EPIPE as i64)
        );
        assert_eq!(c.pc, 0x12340);
        // SIGTERM (15) com SIG_DFL via kill(self): Exit{128+15}.
        let req = SyscallRequest::new(NR_KILL, [k.pid as u64, 15, 0, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Exit { code: 143 }
        );
        assert_eq!(k.terminated_by_signal, Some((1000, 15)));
    }

    #[test]
    fn sa_siginfo_contents_by_origin_and_pending_storage() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x7F000, 0x2000, PageProtection::READ_WRITE)
            .unwrap();
        k.bind_clone(1001, tid(2));
        let mut c = ctx();
        c.pc = 0x12340;
        c.sp = 0x80F00;
        // Handler SA_SIGINFO (flags=4) para SIGUSR1 em 0x4000.
        mem.write_bytes(0x1000, &0x4000u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1008, &4u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x1010, &0u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGACTION, [10, 0x1000, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // kill(self, SIGUSR1): si_code=SI_USER(0), si_pid=1000, si_errno=0.
        let req = SyscallRequest::new(NR_KILL, [1000, 10, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 10);
        assert_eq!(c.pc, 0x4000);
        let info = c.sp + 0x180;
        assert_eq!(mem.read_u32(info).unwrap(), 10);
        assert_eq!(mem.read_u32(info + 4).unwrap() as i32, 0);
        assert_eq!(mem.read_u32(info + 8).unwrap() as i32, 0);
        assert_eq!(mem.read_u32(info + 16).unwrap(), 1000);
        let req = SyscallRequest::new(NR_RT_SIGRETURN, [0; 6]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // tkill(self, SIGUSR1): si_code=SI_TKILL(-6).
        let req = SyscallRequest::new(NR_TKILL, [1000, 10, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 10);
        assert_eq!(mem.read_u32(c.sp + 0x180 + 8).unwrap() as i32, -6);
        let req = SyscallRequest::new(NR_RT_SIGRETURN, [0; 6]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // Bloqueia SIGUSR1 na tid(2) (logico 1001); tkill da main: pendente +
        // origem guardada; try_deliver nao entrega (bloqueado).
        mem.write_bytes(0x1100, &(1u64 << 9).to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGPROCMASK, [0, 0x1100, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_TKILL, [1001, 10, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(k.take_wake_requests(), vec![tid(2)]);
        let mut tctx = ctx();
        tctx.sp = 0x80F00;
        tctx.pc = 0x9999;
        assert_eq!(k.try_deliver_pending(tid(2), &mut tctx, &mut mem), None);
        // Desbloqueia na tid(2) via rt_sigprocmask: entrega com a origem.
        let req = SyscallRequest::new(NR_RT_SIGPROCMASK, [1, 0x1100, 0, 8, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(2), req, &mut tctx, &mut mem).unwrap()),
            10
        );
        assert_eq!(tctx.pc, 0x4000);
        assert_eq!(mem.read_u32(tctx.sp + 0x180 + 8).unwrap() as i32, -6);
        assert_eq!(mem.read_u32(tctx.sp + 0x180 + 16).unwrap(), 1000);
    }

    #[test]
    fn signalfd_reads_blocked_pending_signals_and_wakes_reader() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x2000, 0x3000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        // Bloqueia SIGUSR1 (bit 9) e SIGUSR2 (bit 11).
        let block = (1u64 << 9) | (1u64 << 11);
        mem.write_bytes(0x2000, &block.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_RT_SIGPROCMASK, [0, 0x2000, 0, 8, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // Mascara do signalfd: so SIGUSR1.
        let m1 = 1u64 << 9;
        mem.write_bytes(0x2010, &m1.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_SIGNALFD4, [u64::MAX, 0x2010, 8, O_NONBLOCK, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd >= 3);
        // EAGAIN sem pendencia.
        let req = SyscallRequest::new(NR_READ, [fd, 0x2100, 128, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );
        // SIGUSR2 fora da mascara nao preenche; SIGUSR1 vira siginfo 128 B.
        let req = SyscallRequest::new(NR_KILL, [1000, 12, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2100, 128, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );
        let req = SyscallRequest::new(NR_KILL, [1000, 10, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2100, 128, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 128);
        assert_eq!(mem.read_u32(0x2100).unwrap(), 10);
        assert_eq!(mem.read_u32(0x2110).unwrap(), 1000);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2100, 128, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );
        // Atualiza mascara para SIGUSR2: pendente antigo fica pronto no poll.
        let m2 = 1u64 << 11;
        mem.write_bytes(0x2020, &m2.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_SIGNALFD4, [fd, 0x2020, 8, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            fd as i64
        );
        assert_eq!(k.poll_revents(fd as i64, POLLIN, 1000), POLLIN);
        // Leitura bloqueante: registra waiter e serve via try_wake_sigwait
        // quando o sinal fica pendente (pending write com o siginfo).
        let req = SyscallRequest::new(NR_READ, [fd, 0x2200, 128, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 128);
        let req = SyscallRequest::new(NR_FCNTL, [fd, 4, 0, 0, 0, 0]); // F_SETFL
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2200, 128, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        k.sig_pending.insert(1000, 1u64 << 11);
        assert_eq!(k.try_wake_sigwait(tid(1), &mut mem), Some(128));
        let writes = k.take_pending_writes(tid(1));
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, 0x2200);
        assert_eq!(writes[0].1.len(), 128);
        assert_eq!(
            u32::from_le_bytes(writes[0].1[0..4].try_into().unwrap()),
            12
        );
        // sizemask != 8 -> EINVAL.
        let req = SyscallRequest::new(NR_SIGNALFD4, [u64::MAX, 0x2010, 4, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
    }

    #[test]
    fn timerfd_one_shot_periodic_poll_and_blocking_read() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x2000, 0x3000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        let req = SyscallRequest::new(
            NR_TIMERFD_CREATE,
            [1 /* MONOTONIC */, O_NONBLOCK, 0, 0, 0, 0],
        );
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd >= 3);
        // itimerspec em 0x2010: intervalo zero, valor 100 ms.
        let mut its = [0u8; 32];
        its[24..32].copy_from_slice(&100_000_000u64.to_le_bytes());
        mem.write_bytes(0x2010, &its).unwrap();
        let req = SyscallRequest::new(NR_TIMERFD_SETTIME, [fd, 0, 0x2010, 0x2050, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x2060).unwrap(), 0); // sem expiracao ainda
        assert_eq!(k.poll_revents(fd as i64, POLLIN, 1000), 0);
        let req = SyscallRequest::new(NR_TIMERFD_GETTIME, [fd, 0x2080, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let rem = mem.read_u64(0x2098).unwrap();
        assert!(rem > 0 && rem <= 100_000_000);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2100, 8, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );
        let dl = k.next_wait_deadline().expect("deadline do timerfd");
        assert_eq!(k.expire_futex_waits(dl - 1), 0);
        assert_eq!(k.expire_futex_waits(dl), 1);
        assert_eq!(k.poll_revents(fd as i64, POLLIN, 1000), POLLIN);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2100, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);
        assert_eq!(mem.read_u64(0x2100).unwrap(), 1);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2100, 8, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EAGAIN as i64)
        );
        // Periodico 10 ms: apos 35 ms o contador acumula >= 3.
        let mut buf = [0u8; 32];
        buf[8..16].copy_from_slice(&10_000_000u64.to_le_bytes());
        buf[24..32].copy_from_slice(&10_000_000u64.to_le_bytes());
        mem.write_bytes(0x2010, &buf).unwrap();
        let req = SyscallRequest::new(NR_TIMERFD_SETTIME, [fd, 0, 0x2010, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let now = k.now_ns();
        k.expire_futex_waits(now + 35_000_000);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2100, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 8);
        let ticks = mem.read_u64(0x2100).unwrap();
        assert!((3..=4).contains(&ticks), "ticks={ticks}");
        // Disarm: valor zero limpa expiracao.
        let zero = [0u8; 32];
        mem.write_bytes(0x2010, &zero).unwrap();
        let req = SyscallRequest::new(NR_TIMERFD_SETTIME, [fd, 0, 0x2010, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(k.next_wait_deadline(), None);
        // Leitura bloqueante one-shot 20 ms: acorda no expire com ticks=1.
        let mut its = [0u8; 32];
        its[24..32].copy_from_slice(&20_000_000u64.to_le_bytes());
        mem.write_bytes(0x2010, &its).unwrap();
        let req = SyscallRequest::new(NR_TIMERFD_SETTIME, [fd, 0, 0x2010, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_FCNTL, [fd, 4, 0, 0, 0, 0]); // F_SETFL
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2100, 8, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        let dl = k.next_wait_deadline().expect("deadline da leitura");
        assert_eq!(k.expire_futex_waits(dl), 1);
        assert_eq!(k.take_wake_requests(), vec![tid(1)]);
        assert_eq!(k.take_pending_x0(tid(1)), Some(8));
        let writes = k.take_pending_writes(tid(1));
        assert_eq!(writes.len(), 1);
        assert_eq!(u64::from_le_bytes(writes[0].1[..8].try_into().unwrap()), 1);
    }

    #[test]
    fn process_groups_setpgid_setsid_kill_group_and_group_waits() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x2000, 0x2000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        c.pc = 0x4000;
        c.sp = 0x3F00;
        // Cria dois filhos 1001 (tid2) e 1002 (tid3).
        let req = SyscallRequest::new(NR_CLONE, [17, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        k.take_pending_clones();
        k.bind_clone(1001, tid(2));
        let mut c1 = ctx();
        c1.pc = 0x4000;
        let mut m1 = mem.snapshot();
        let req = SyscallRequest::new(NR_CLONE, [17, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1002);
        k.take_pending_clones();
        k.bind_clone(1002, tid(3));
        let mut c2 = ctx();
        c2.pc = 0x4000;
        let mut m2 = mem.snapshot();
        // Filho 1001 herda pgid/sid 1000 e entra em novo grupo (1001).
        let req = SyscallRequest::new(NR_GETPGID, [0, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c1, &mut m1).unwrap()), 1000);
        let req = SyscallRequest::new(NR_SETPGID, [0, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c1, &mut m1).unwrap()), 0);
        // Pai move 1002 para o grupo 1001.
        let req = SyscallRequest::new(NR_SETPGID, [1002, 1001, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_GETPGID, [1002, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1001);
        // Sessão herdada do pai (1000).
        let req = SyscallRequest::new(NR_GETSID, [1002, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1000);
        // Pai espera pelo grupo -1001 (bloqueia).
        let req = SyscallRequest::new(NR_WAIT4, [(-1001i64) as u64, 0x2010, 0, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        // kill(-1001, SIGTERM): pendente nos dois filhos do grupo.
        let req = SyscallRequest::new(NR_KILL, [(-1001i64) as u64, 15, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let wakes = k.take_wake_requests();
        assert!(wakes.contains(&tid(2)) && wakes.contains(&tid(3)));
        assert_eq!(
            k.try_deliver_pending(tid(2), &mut c1, &mut m1),
            Some(SigDelivery::Terminate(15))
        );
        assert_eq!(
            k.try_deliver_pending(tid(3), &mut c2, &mut m2),
            Some(SigDelivery::Terminate(15))
        );
        // Pai acordado com um filho; o segundo evento fica na fila do grupo.
        let parent_wakes = k.take_wake_requests();
        assert!(parent_wakes.contains(&tid(1)));
        let first_pid = k.take_pending_x0(tid(1)).unwrap();
        assert!(first_pid == 1001 || first_pid == 1002);
        let writes = k.take_pending_writes(tid(1));
        assert_eq!(writes.len(), 1);
        assert_eq!(u32::from_le_bytes(writes[0].1[..4].try_into().unwrap()), 15);
        let req = SyscallRequest::new(NR_WAIT4, [(-1001i64) as u64, 0x2020, 0, 0, 0, 0]);
        let second = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap());
        assert!(second == 1001 || second == 1002);
        assert_ne!(second as u64, first_pid as u64);
        assert_eq!(mem.read_u32(0x2020).unwrap(), 15);
        let req = SyscallRequest::new(NR_KILL, [(-1001i64) as u64, 0, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ESRCH as i64)
        );
        // Filho 1003 em grupo próprio; waitid(P_PGID) reporta exit 7.
        let req = SyscallRequest::new(NR_CLONE, [17, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1003);
        k.take_pending_clones();
        k.bind_clone(1003, tid(4));
        let mut c3 = ctx();
        c3.pc = 0x4000;
        let mut m3 = mem.snapshot();
        let req = SyscallRequest::new(NR_SETPGID, [1003, 1003, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_SETSID, [0, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1000);
        let req = SyscallRequest::new(NR_SETSID, [0, 0, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EPERM as i64)
        );
        let req = SyscallRequest::new(NR_EXIT_GROUP, [7, 0, 0, 0, 0, 0]);
        assert_eq!(
            k.syscall(tid(4), req, &mut c3, &mut m3).unwrap(),
            SyscallDisposition::Exit { code: 7 }
        );
        let req = SyscallRequest::new(NR_WAITID, [2, 1003, 0x2030, 4, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u32(0x2030).unwrap(), 17);
        assert_eq!(mem.read_u32(0x2038).unwrap() as i32, 1);
        assert_eq!(mem.read_u32(0x2040).unwrap(), 1003);
        assert_eq!(mem.read_u32(0x2048).unwrap() as i32, 7);
    }

    #[test]
    fn memfd_seals_fallocate_ioctl_getcpu_rseq_and_membarrier() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x2000, 0x2000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        mem.write_bytes(0x2020, b"mfd\0").unwrap();
        // memfd_create com MFD_ALLOW_SEALING.
        let req = SyscallRequest::new(NR_MEMFD_CREATE, [0x2020, 2, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd >= 3);
        mem.write_bytes(0x2100, b"abc").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [fd, 0x2100, 3, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 3);
        let req = SyscallRequest::new(NR_LSEEK, [fd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2140, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 3);
        let mut rb = [0u8; 3];
        mem.read_bytes(0x2140, &mut rb).unwrap();
        assert_eq!(&rb, b"abc");
        let req = SyscallRequest::new(NR_PREAD64, [fd, 0x2160, 2, 1, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let mut rb2 = [0u8; 2];
        mem.read_bytes(0x2160, &mut rb2).unwrap();
        assert_eq!(&rb2, b"bc");
        // Selos: GROW bloqueia extensao; SHRINK bloqueia reducao; WRITE
        // bloqueia escrita/fallocate; SEAL trava novos selos.
        let req = SyscallRequest::new(NR_FCNTL, [fd, F_ADD_SEALS, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_FCNTL, [fd, F_GET_SEALS, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        let req = SyscallRequest::new(NR_FTRUNCATE, [fd, 10, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EPERM as i64)
        );
        let req = SyscallRequest::new(NR_FALLOCATE, [fd, 0, 0, 10, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EPERM as i64)
        );
        let req = SyscallRequest::new(NR_FTRUNCATE, [fd, 2, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_FCNTL, [fd, F_ADD_SEALS, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_FTRUNCATE, [fd, 1, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EPERM as i64)
        );
        let req = SyscallRequest::new(NR_FCNTL, [fd, F_ADD_SEALS, 8, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_WRITE, [fd, 0x2100, 1, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EPERM as i64)
        );
        let req = SyscallRequest::new(NR_FCNTL, [fd, F_ADD_SEALS, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_FCNTL, [fd, F_ADD_SEALS, 16, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EPERM as i64)
        );
        // fallocate em outro memfd: estende, KEEP_SIZE, PUNCH e ZERO_RANGE.
        let req = SyscallRequest::new(NR_MEMFD_CREATE, [0x2020, 0, 0, 0, 0, 0]);
        let fd2 = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_FALLOCATE, [fd2, 0, 20, 10, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_LSEEK, [fd2, 0, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 30);
        let req = SyscallRequest::new(NR_FALLOCATE, [fd2, 1, 100, 10, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_LSEEK, [fd2, 0, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 30);
        let req = SyscallRequest::new(NR_FALLOCATE, [fd2, 2, 0, 5, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
        // sync_file_range e getcpu/rseq/membarrier.
        let req = SyscallRequest::new(NR_SYNC_FILE_RANGE, [fd2, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_SYNC_FILE_RANGE, [fd2, 0, 0, 8, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
        let req = SyscallRequest::new(NR_GETCPU, [0x2200, 0x2204, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u32(0x2200).unwrap(), 0);
        assert_eq!(mem.read_u32(0x2204).unwrap(), 0);
        let req = SyscallRequest::new(NR_GETCPU, [0x9000, 0, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EFAULT as i64)
        );
        let req = SyscallRequest::new(NR_RSEQ, [0x2240, 32, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_MEMBARRIER, [0, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0x18);
        let req = SyscallRequest::new(NR_MEMBARRIER, [2, 0, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
        // ioctl TIOCGWINSZ/FIONREAD/TIOCGPGRP e erros.
        let req = SyscallRequest::new(NR_IOCTL, [1, 0x5413, 0x2300, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert!(mem.read_u32(0x2300).unwrap() != 0);
        let req = SyscallRequest::new(NR_IOCTL, [1, 0x541B, 0x2308, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_IOCTL, [1, 0x1234, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ENOTTY as i64)
        );
        let req = SyscallRequest::new(NR_IOCTL, [999, 0x5413, 0, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EBADF as i64)
        );
        // mmap(MAP_PRIVATE) le o conteudo do memfd (snapshot).
        let req = SyscallRequest::new(NR_MEMFD_CREATE, [0x2020, 0, 0, 0, 0, 0]);
        let mf = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        mem.write_bytes(0x2100, b"MAP").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [mf, 0x2100, 3, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 3);
        let req = SyscallRequest::new(NR_MMAP, [0, 4096, 3, 2, mf, 0]);
        let addr = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(addr >= MMAP_START);
        let mut mb = [0u8; 3];
        mem.read_bytes(addr, &mut mb).unwrap();
        assert_eq!(&mb, b"MAP");
    }

    #[test]
    fn synthetic_property_area_files_have_valid_bionic_layout() {
        let info = synthetic_property_file("/dev/__properties__/property_info").unwrap();
        assert!(info.len() >= 24);
        let u32_at = |b: &[u8], off: usize| u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
        assert_eq!(u32_at(&info, 0), 1); // current_version
        assert!(u32_at(&info, 4) <= 1); // minimum_supported_version
        assert_eq!(u32_at(&info, 8) as usize, info.len());
        let ctx_off = u32_at(&info, 12) as usize;
        let root_off = u32_at(&info, 20) as usize;
        assert_eq!(u32_at(&info, ctx_off), 1);
        let ctx_str_off = u32_at(&info, ctx_off + 4) as usize;
        let ctx_str = &info[ctx_str_off..];
        assert!(ctx_str.starts_with(SYNTH_PROP_CONTEXT.as_bytes()));
        let entry_off = u32_at(&info, root_off) as usize;
        assert_eq!(u32_at(&info, entry_off + 8), 0); // context_index 0
                                                     // Area de contexto: magic/version no header e trie com propriedades.
        let area =
            synthetic_property_file(&format!("/dev/__properties__/{SYNTH_PROP_CONTEXT}")).unwrap();
        assert_eq!(u32_at(&area, 8), PROP_AREA_MAGIC);
        assert_eq!(u32_at(&area, 12), PROP_AREA_VERSION);
        assert!(area.windows(20).any(|w| w == b"ro.build.version.sdk"));
        assert!(area.windows(2).any(|w| w == b"30"));
        // properties_serial e o diretorio virtual existem.
        let serial = synthetic_property_file("/dev/__properties__/properties_serial").unwrap();
        assert_eq!(u32_at(&serial, 8), PROP_AREA_MAGIC);
        assert!(synthetic_property_exists("/dev/__properties__"));
        assert!(synthetic_property_exists(
            "/dev/__properties__/property_info"
        ));
        assert!(!synthetic_property_exists("/dev/__properties__/nope"));
        // Syscalls: stat/faccessat/openat/fstat/read do property_info.
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        mem.map_zeroed(0x2000, 0x3000, PageProtection::READ_WRITE)
            .unwrap();
        mem.write_bytes(0x2100, b"/dev/__properties__/property_info\0")
            .unwrap();
        let req = SyscallRequest::new(NR_NEWFSTATAT, [AT_FDCWD, 0x2100, 0x2300, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(mem.read_u64(0x2300 + 48).unwrap() as usize, info.len());
        let req = SyscallRequest::new(NR_FACCESSAT, [AT_FDCWD, 0x2100, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x2100, 0x88000, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd >= 3);
        let req = SyscallRequest::new(NR_READ, [fd, 0x2500, 24, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 24);
        assert_eq!(mem.read_u32(0x2500).unwrap(), 1);
        assert_eq!(mem.read_u32(0x2508).unwrap() as usize, info.len());
        // Contexto abre com o header prop_area valido.
        let ctx_path = format!("/dev/__properties__/{SYNTH_PROP_CONTEXT}\0");
        mem.write_bytes(0x2200, ctx_path.as_bytes()).unwrap();
        let req = SyscallRequest::new(NR_OPENAT, [AT_FDCWD, 0x2200, 0x88000, 0, 0, 0]);
        let cfd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(cfd >= 3);
        let req = SyscallRequest::new(NR_READ, [cfd, 0x2600, 16, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 16);
        assert_eq!(mem.read_u32(0x2608).unwrap(), PROP_AREA_MAGIC);
        assert_eq!(mem.read_u32(0x260c).unwrap(), PROP_AREA_VERSION);
    }

    #[test]
    fn pwrite64_preserves_position_and_sendfile_copies_with_optional_offset() {
        let (mut k, mut mem) = setup();
        let mut c = ctx();
        mem.map_zeroed(0x2000, 0x4000, PageProtection::READ_WRITE)
            .unwrap();
        mem.write_bytes(0x2100, b"m1\0").unwrap();
        let req = SyscallRequest::new(NR_MEMFD_CREATE, [0x2100, 0, 0, 0, 0, 0]);
        let src = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        let req = SyscallRequest::new(NR_MEMFD_CREATE, [0x2100, 0, 0, 0, 0, 0]);
        let dst = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        mem.write_bytes(0x2200, b"abcdef").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [src, 0x2200, 6, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 6);
        // pwrite64 no offset 2 nao muda a posicao corrente (6).
        mem.write_bytes(0x2220, b"XY").unwrap();
        let req = SyscallRequest::new(NR_PWRITE64, [src, 0x2220, 2, 2, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let req = SyscallRequest::new(NR_LSEEK, [src, 0, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 6);
        // sendfile com offset_ptr explicito 0: le "abXY" sem mover a fonte.
        mem.write_u64(0x2300, 0).unwrap();
        let req = SyscallRequest::new(NR_SENDFILE, [dst, src, 0x2300, 4, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        assert_eq!(mem.read_u64(0x2300).unwrap(), 4);
        let req = SyscallRequest::new(NR_LSEEK, [src, 0, 1, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 6);
        let req = SyscallRequest::new(NR_PREAD64, [dst, 0x2240, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        let mut got = [0u8; 4];
        mem.read_bytes(0x2240, &mut got).unwrap();
        assert_eq!(&got, b"abXY");
        // sendfile sem offset_ptr usa a posicao corrente; destino=4.
        let req = SyscallRequest::new(NR_LSEEK, [src, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_LSEEK, [dst, 4, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        let req = SyscallRequest::new(NR_SENDFILE, [dst, src, 0, 2, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let req = SyscallRequest::new(NR_PREAD64, [dst, 0x2260, 6, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 6);
        let mut got6 = [0u8; 6];
        mem.read_bytes(0x2260, &mut got6).unwrap();
        assert_eq!(&got6, b"abXYab");
        // pipe nao e fonte de sendfile (EINVAL) e pwrite em pipe e ESPIPE.
        let req = SyscallRequest::new(NR_PIPE2, [0x2400, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let rfd = mem.read_u32(0x2400).unwrap() as u64;
        let wfd = mem.read_u32(0x2404).unwrap() as u64;
        let req = SyscallRequest::new(NR_SENDFILE, [dst, rfd, 0, 1, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(EINVAL as i64)
        );
        let req = SyscallRequest::new(NR_PWRITE64, [wfd, 0x2200, 1, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()),
            -(ESPIPE as i64)
        );
    }

    #[test]
    fn scm_rights_holds_refs_after_sender_close_and_drops_with_receiver() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x2000, 0x2000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        // socketpair stream [3,4] e pipe [5,6].
        let req = SyscallRequest::new(NR_SOCKETPAIR, [1, 1, 0, 0x2000, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let (sv0, sv1) = (
            mem.read_u32(0x2000).unwrap() as u64,
            mem.read_u32(0x2004).unwrap() as u64,
        );
        let req = SyscallRequest::new(NR_PIPE2, [0x2010, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let pr = mem.read_u32(0x2010).unwrap() as u64;
        let pw = mem.read_u32(0x2014).unwrap() as u64;
        // Envia "x" + SCM_RIGHTS(pw) por sv0.
        mem.write_bytes(0x2100, b"x").unwrap();
        mem.write_bytes(0x2110, &0x2100u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x2118, &1u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x2120, &20u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x2128, &1i32.to_le_bytes()).unwrap();
        mem.write_bytes(0x212c, &1i32.to_le_bytes()).unwrap();
        mem.write_bytes(0x2130, &(pw as u32).to_le_bytes()).unwrap();
        let mut mh = [0u8; 56];
        mh[16..24].copy_from_slice(&0x2110u64.to_le_bytes());
        mh[24..32].copy_from_slice(&1u64.to_le_bytes());
        mh[32..40].copy_from_slice(&0x2120u64.to_le_bytes());
        mh[40..48].copy_from_slice(&24u64.to_le_bytes());
        mem.write_bytes(0x2200, &mh).unwrap();
        let req = SyscallRequest::new(NR_SENDMSG, [sv0, 0x2200, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        // Fecha o fd original do pipe e o socket remetente.
        let req = SyscallRequest::new(NR_CLOSE, [pw, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let req = SyscallRequest::new(NR_CLOSE, [sv0, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // Receptor ainda recebe o fd (ref mantida na fila de controle).
        let mut rmh = [0u8; 56];
        mem.write_bytes(0x2360, &0x2300u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x2368, &1u64.to_le_bytes()).unwrap();
        rmh[16..24].copy_from_slice(&0x2360u64.to_le_bytes());
        rmh[24..32].copy_from_slice(&1u64.to_le_bytes());
        rmh[32..40].copy_from_slice(&0x2320u64.to_le_bytes());
        rmh[40..48].copy_from_slice(&24u64.to_le_bytes());
        mem.write_bytes(0x2280, &rmh).unwrap();
        let req = SyscallRequest::new(NR_RECVMSG, [sv1, 0x2280, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        let nfd = mem.read_u32(0x2330).unwrap() as u64;
        assert!(nfd >= 3 && nfd != pw);
        mem.write_bytes(0x2400, b"OK").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [nfd, 0x2400, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let req = SyscallRequest::new(NR_READ, [pr, 0x2410, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        let mut got = [0u8; 2];
        mem.read_bytes(0x2410, &mut got).unwrap();
        assert_eq!(&got, b"OK");
    }

    #[test]
    fn tee_and_vmsplice_block_until_pipe_data_or_space() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x2000, 0x2000, PageProtection::READ_WRITE)
            .unwrap();
        mem.map_zeroed(0x100000, 0x10000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        // tee bloqueia com origem vazia; write acorda e não consome.
        let req = SyscallRequest::new(NR_PIPE2, [0x2500, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let t1r = mem.read_u32(0x2500).unwrap() as u64;
        let t1w = mem.read_u32(0x2504).unwrap() as u64;
        let req = SyscallRequest::new(NR_PIPE2, [0x2510, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let t2r = mem.read_u32(0x2510).unwrap() as u64;
        let t2w = mem.read_u32(0x2514).unwrap() as u64;
        let req = SyscallRequest::new(NR_TEE, [t1r, t2w, 4, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        mem.write_bytes(0x2100, b"WXYZ").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [t1w, 0x2100, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 4);
        assert_eq!(k.take_pending_x0(tid(1)), Some(4));
        let req = SyscallRequest::new(NR_READ, [t1r, 0x2110, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        let req = SyscallRequest::new(NR_READ, [t2r, 0x2120, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        mem.read_bytes(0x2120, &mut [0u8; 4]).unwrap();
        let mut got = [0u8; 4];
        mem.read_bytes(0x2120, &mut got).unwrap();
        assert_eq!(&got, b"WXYZ");

        // vmsplice pipe->iovecs bloqueia em pipe vazio.
        let req = SyscallRequest::new(NR_PIPE2, [0x2520, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let vpr = mem.read_u32(0x2520).unwrap() as u64;
        let vpw = mem.read_u32(0x2524).unwrap() as u64;
        mem.write_bytes(0x3000, &0x3100u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x3008, &4u64.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_VMSPLICE, [vpr, 0x3000, 1, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        mem.write_bytes(0x2130, b"VMS!").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [vpw, 0x2130, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 4);
        assert_eq!(k.take_pending_x0(tid(1)), Some(4));
        mem.read_bytes(0x3100, &mut got).unwrap();
        assert_eq!(&got, b"VMS!");

        // vmsplice iovecs->pipe bloqueia com pipe cheio; read libera espaço.
        let req = SyscallRequest::new(NR_PIPE2, [0x2530, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let qr = mem.read_u32(0x2530).unwrap() as u64;
        let qw = mem.read_u32(0x2534).unwrap() as u64;
        let req = SyscallRequest::new(NR_WRITE, [qw, 0x100000, PIPE_CAP as u64, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()),
            PIPE_CAP as i64
        );
        mem.write_bytes(0x3010, &0x3020u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x3018, &3u64.to_le_bytes()).unwrap();
        mem.write_bytes(0x3020, b"ABC").unwrap();
        let req = SyscallRequest::new(NR_VMSPLICE, [qw, 0x3010, 1, 0, 0, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        let req = SyscallRequest::new(NR_READ, [qr, 0x1400, 3, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 3);
        assert_eq!(k.take_pending_x0(tid(1)), Some(3));
    }

    #[test]
    fn netlink_routes_and_neigh_dumps() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x2000, 0x4000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        let req = SyscallRequest::new(NR_SOCKET, [16, 3, 0, 0, 0, 0]);
        let fd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;
        assert!(fd >= 3);
        // sockaddr_nl family=16.
        mem.write_bytes(0x2100, &16u16.to_le_bytes()).unwrap();
        let req = SyscallRequest::new(NR_BIND, [fd, 0x2100, 12, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        // RTM_GETROUTE dump AF_INET.
        let mut reqb = vec![0u8; 28];
        reqb[0..4].copy_from_slice(&28u32.to_le_bytes());
        reqb[4..6].copy_from_slice(&26u16.to_le_bytes());
        reqb[6..8].copy_from_slice(&0x301u16.to_le_bytes());
        reqb[8..12].copy_from_slice(&1u32.to_le_bytes());
        reqb[16] = 2;
        mem.write_bytes(0x2200, &reqb).unwrap();
        let req = SyscallRequest::new(NR_SENDTO, [fd, 0x2200, 28, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 28);
        let req = SyscallRequest::new(NR_RECVFROM, [fd, 0x2300, 0x1000, 0, 0, 0]);
        let n = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as usize;
        let mut rb = vec![0u8; n];
        mem.read_bytes(0x2300, &mut rb).unwrap();
        // Primeiro RTM_NEWROUTE (24) e NLMSG_DONE (3) no fim.
        assert_eq!(u16::from_le_bytes([rb[4], rb[5]]), 24);
        assert_eq!(rb[16], 2); // AF_INET
        assert_eq!(rb[17], 8); // 127.0.0.0/8
        let mut saw_done = false;
        let mut off = 0usize;
        while off + 16 <= rb.len() {
            let mlen = u32::from_le_bytes(rb[off..off + 4].try_into().unwrap()) as usize;
            if u16::from_le_bytes([rb[off + 4], rb[off + 5]]) == 3 {
                saw_done = true;
            }
            assert!(mlen >= 16);
            off += (mlen + 3) & !3;
        }
        assert!(saw_done);
        // RTM_GETNEIGH dump AF_INET.
        reqb[4..6].copy_from_slice(&30u16.to_le_bytes());
        reqb[8..12].copy_from_slice(&2u32.to_le_bytes());
        mem.write_bytes(0x2200, &reqb).unwrap();
        let req = SyscallRequest::new(NR_SENDTO, [fd, 0x2200, 28, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 28);
        let req = SyscallRequest::new(NR_RECVFROM, [fd, 0x2300, 0x1000, 0, 0, 0]);
        let n = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as usize;
        mem.read_bytes(0x2300, &mut rb[..n]).unwrap();
        assert_eq!(u16::from_le_bytes([rb[4], rb[5]]), 28); // RTM_NEWNEIGH
        assert_eq!(rb[16], 2);
        assert_eq!(u16::from_le_bytes([rb[16 + 8], rb[16 + 9]]), 0x80);
    }

    #[test]
    fn splice_blocks_on_empty_source_pipe_and_full_dest_pipe_then_wakes() {
        let (mut k, mut mem) = setup();
        mem.map_zeroed(0x2000, 0x4000, PageProtection::READ_WRITE)
            .unwrap();
        mem.map_zeroed(0x100000, 0x10000, PageProtection::READ_WRITE)
            .unwrap();
        let mut c = ctx();
        // pipe [r=3, w=4] e memfd 5.
        let req = SyscallRequest::new(NR_PIPE2, [0x2500, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let rfd = mem.read_u32(0x2500).unwrap() as u64;
        let wfd = mem.read_u32(0x2504).unwrap() as u64;
        mem.write_bytes(0x2000, b"hbm\0").unwrap();
        let req = SyscallRequest::new(NR_MEMFD_CREATE, [0x2000, 0, 0, 0, 0, 0]);
        let mfd = ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()) as u64;

        // Fonte vazia: splice(len=4) bloqueia; write de 5 bytes acorda com 4
        // e deixa 1 byte no pipe.
        let req = SyscallRequest::new(NR_SPLICE, [rfd, 0, mfd, 0, 4, 0]);
        assert_eq!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block {
                token: PendingOpId::from_raw(1000)
            }
        );
        mem.write_bytes(0x2100, b"hello").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [wfd, 0x2100, 5, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 5);
        assert_eq!(k.take_pending_x0(tid(1)), Some(4));
        let req = SyscallRequest::new(NR_PREAD64, [mfd, 0x2110, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 4);
        let mut got = [0u8; 4];
        mem.read_bytes(0x2110, &mut got).unwrap();
        assert_eq!(&got, b"hell");
        let req = SyscallRequest::new(NR_READ, [rfd, 0x2120, 4, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 1);
        let mut rest = [0u8; 1];
        mem.read_bytes(0x2120, &mut rest).unwrap();
        assert_eq!(&rest, b"o");

        // Escrita parcial acorda com o que houver (3 bytes, não espera 8).
        let req = SyscallRequest::new(NR_SPLICE, [rfd, 0, mfd, 0, 8, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        mem.write_bytes(0x2100, b"abc").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [wfd, 0x2100, 3, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 3);
        assert_eq!(k.take_pending_x0(tid(1)), Some(3));

        // off_out explícito: a atualização do ponteiro vai em pending_writes.
        mem.write_u64(0x2300, 10).unwrap();
        let req = SyscallRequest::new(NR_SPLICE, [rfd, 0, mfd, 0x2300, 4, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        mem.write_bytes(0x2100, b"XY").unwrap();
        let req = SyscallRequest::new(NR_WRITE, [wfd, 0x2100, 2, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 2);
        assert_eq!(k.take_pending_x0(tid(1)), Some(2));
        let writes = k.take_pending_writes(tid(1));
        assert!(writes.iter().any(|(addr, bytes)| *addr == 0x2300
            && u64::from_le_bytes(bytes[..8].try_into().unwrap()) == 12));
        let req = SyscallRequest::new(NR_PREAD64, [mfd, 0x2130, 2, 10, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 2);
        mem.read_bytes(0x2130, &mut got[..2]).unwrap();
        assert_eq!(&got[..2], b"XY");

        // EOF: fechar a escrita acorda o splice bloqueado com 0.
        let req = SyscallRequest::new(NR_SPLICE, [rfd, 0, mfd, 0, 4, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        let req = SyscallRequest::new(NR_CLOSE, [wfd, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 0);
        assert_eq!(k.take_pending_x0(tid(1)), Some(0));

        // Destino pipe cheio: splice bloqueia; um read libera espaço e o
        // splice escreve os 3 bytes disponíveis (offsets explícitos).
        let req = SyscallRequest::new(NR_PIPE2, [0x2510, 0, 0, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 0);
        let dr = mem.read_u32(0x2510).unwrap() as u64;
        let dw = mem.read_u32(0x2514).unwrap() as u64;
        let req = SyscallRequest::new(NR_WRITE, [dw, 0x100000, PIPE_CAP as u64, 0, 0, 0]);
        assert_eq!(
            ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()),
            PIPE_CAP as i64
        );
        mem.write_bytes(0x2140, b"PQRST").unwrap();
        let req = SyscallRequest::new(NR_PWRITE64, [mfd, 0x2140, 5, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(1), req, &mut c, &mut mem).unwrap()), 5);
        mem.write_u64(0x2310, 0).unwrap();
        let req = SyscallRequest::new(NR_SPLICE, [mfd, 0x2310, dw, 0, 5, 0]);
        assert!(matches!(
            k.syscall(tid(1), req, &mut c, &mut mem).unwrap(),
            SyscallDisposition::Block { .. }
        ));
        let req = SyscallRequest::new(NR_READ, [dr, 0x2150, 3, 0, 0, 0]);
        assert_eq!(ret(k.syscall(tid(2), req, &mut c, &mut mem).unwrap()), 3);
        assert_eq!(k.take_pending_x0(tid(1)), Some(3));
        let writes = k.take_pending_writes(tid(1));
        assert!(writes.iter().any(|(addr, bytes)| *addr == 0x2310
            && u64::from_le_bytes(bytes[..8].try_into().unwrap()) == 3));
    }
}
