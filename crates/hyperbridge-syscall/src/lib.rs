//! Serviço mínimo de syscalls Linux/Android AArch64 (G1).
//!
//! Implementa o subconjunto necessário para o critério de saída do G1
//! (`write`/`exit` + identidade de processo/thread + `brk`/`uname`/
//! `getrandom` para não travar binários de teste). A ABI completa
//! (~150–200 syscalls), fds, VFS e threads reais ficam para G2/G3
//! (`hb-kernel`). Syscall desconhecida responde `-ENOSYS`, nunca derruba
//! a thread em silêncio.

#![forbid(unsafe_code)]

use hyperbridge_core::{
    GuestCpuContext, GuestThreadId, HostCallRequest, HostError, SyscallRequest,
};
use hyperbridge_dispatcher::{ExitServices, HostCallDisposition, SyscallDisposition};

/// `svc #1` — HLE de libs de vendor (proposta §3.5). Id 1: `log(ptr, len)`
/// lê `len` bytes da memória guest e anexa a `MinimalKernel::hle_logs`.
pub const HLE_HOST_LOG: u32 = 1;
use hyperbridge_memory::GuestMemory;

// Números da ABI Linux aarch64 (asm-generic/unistd.h).
pub const NR_WRITE: u64 = 64;
pub const NR_EXIT: u64 = 93;
pub const NR_EXIT_GROUP: u64 = 94;
pub const NR_SET_TID_ADDRESS: u64 = 96;
pub const NR_UNAME: u64 = 160;
pub const NR_GETPID: u64 = 172;
pub const NR_GETPPID: u64 = 173;
pub const NR_GETUID: u64 = 174;
pub const NR_GETEUID: u64 = 175;
pub const NR_GETGID: u64 = 176;
pub const NR_GETEGID: u64 = 177;
pub const NR_GETTID: u64 = 178;
pub const NR_BRK: u64 = 214;
pub const NR_GETRANDOM: u64 = 278;

// Erros como retorno negativo (x0 = -errno).
pub const EFAULT: u64 = 14;
pub const EBADF: u64 = 9;
pub const ENOSYS: u64 = 38;

const MAX_IO_BYTES: usize = 1 << 20;
const UTS_FIELD_LEN: usize = 65;
const UTS_ENTRIES: [&str; 6] = ["Linux", "hyperbridge", "5.10.0", "#1", "aarch64", "(none)"];
const BRK_LIMIT: u64 = 0x7000_0000;

#[derive(Debug, Clone)]
pub struct MinimalKernel {
    pub pid: i32,
    /// Saída capturada de `write(1, ...)`.
    pub stdout: Vec<u8>,
    /// Saída capturada de `write(2, ...)`.
    pub stderr: Vec<u8>,
    /// Valor atual de `brk` (só contabilidade; não mapeia memória).
    pub brk: u64,
    /// Números de syscall não implementados, na ordem em que chegaram.
    pub unsupported: Vec<u64>,
    /// Mensagens capturadas via HLE `svc #1` (id [`HLE_HOST_LOG`]).
    pub hle_logs: Vec<Vec<u8>>,
    /// Ids de host call (`svc #1`) não implementados.
    pub unsupported_host_calls: Vec<u32>,
    rng_state: u64,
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

impl MinimalKernel {
    pub fn new() -> Self {
        Self {
            pid: 1000,
            stdout: Vec::new(),
            stderr: Vec::new(),
            brk: 0,
            unsupported: Vec::new(),
            hle_logs: Vec::new(),
            unsupported_host_calls: Vec::new(),
            rng_state: 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn write(&mut self, fd: u64, buf: u64, count: u64, memory: &GuestMemory) -> SyscallDisposition {
        if count == 0 {
            return ok(0);
        }
        if fd != 1 && fd != 2 {
            return err(EBADF);
        }
        let len = count.min(MAX_IO_BYTES as u64) as usize;
        let mut data = vec![0u8; len];
        if memory.read_bytes(buf, &mut data).is_err() {
            return err(EFAULT);
        }
        if fd == 1 {
            self.stdout.extend_from_slice(&data);
        } else {
            self.stderr.extend_from_slice(&data);
        }
        ok(len as u64)
    }

    fn uname(&self, addr: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        let mut out = vec![0u8; UTS_FIELD_LEN * UTS_ENTRIES.len()];
        for (i, field) in UTS_ENTRIES.iter().enumerate() {
            let bytes = field.as_bytes();
            let start = i * UTS_FIELD_LEN;
            out[start..start + bytes.len()].copy_from_slice(bytes);
        }
        if memory.write_bytes(addr, &out).is_err() {
            return err(EFAULT);
        }
        ok(0)
    }

    fn getrandom(&mut self, buf: u64, len: u64, memory: &mut GuestMemory) -> SyscallDisposition {
        let len = len.min(MAX_IO_BYTES as u64) as usize;
        let mut data = vec![0u8; len];
        for byte in &mut data {
            // xorshift64* determinístico — suficiente p/ G1 (não é CSPRNG).
            let mut x = self.rng_state;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.rng_state = x;
            *byte = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
        if memory.write_bytes(buf, &data).is_err() {
            return err(EFAULT);
        }
        ok(len as u64)
    }

    fn brk(&mut self, addr: u64) -> SyscallDisposition {
        if addr != 0 && addr <= BRK_LIMIT {
            self.brk = addr;
        }
        ok(self.brk)
    }

    fn handle(
        &mut self,
        thread_id: GuestThreadId,
        request: SyscallRequest,
        memory: &mut GuestMemory,
    ) -> SyscallDisposition {
        let a = request.args;
        match request.number {
            NR_WRITE => self.write(a[0], a[1], a[2], memory),
            NR_EXIT | NR_EXIT_GROUP => SyscallDisposition::Exit { code: a[0] as i32 },
            NR_GETPID => ok(self.pid as u64),
            NR_GETPPID => ok(1),
            NR_GETTID | NR_SET_TID_ADDRESS => ok(thread_id.raw()),
            NR_GETUID | NR_GETEUID => ok(0),
            NR_GETGID | NR_GETEGID => ok(0),
            NR_UNAME => self.uname(a[0], memory),
            NR_GETRANDOM => self.getrandom(a[0], a[1], memory),
            NR_BRK => self.brk(a[0]),
            other => {
                self.unsupported.push(other);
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
        _context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> Result<SyscallDisposition, HostError> {
        Ok(self.handle(thread_id, request, memory))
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
                if memory.read_bytes(request.args[0], &mut data).is_err() {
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
        assert_eq!(k.brk, 0x2000_0000);
        let _ = k
            .syscall(
                tid(1),
                SyscallRequest::new(NR_BRK, [0x8000_0000, 0, 0, 0, 0, 0]),
                &mut c,
                &mut mem,
            )
            .unwrap();
        assert_eq!(k.brk, 0x2000_0000);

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
}
