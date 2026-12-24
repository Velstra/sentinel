//! Which hooks of the data plane the kernel has on a link right now.
//!
//! The pins below `/sys/fs/bpf` answer another question, namely which hooks stay
//! when the agent ends. There is none for a link whose name has a dot, as in
//! `eth1.20`: the kernel does not take such a name there.

/// The hooks attached to a link.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AttachedHooks {
    pub(crate) ingress: bool,
    pub(crate) egress: bool,
}

/// The hooks on the device with this index. Root only: for anybody else, and
/// where the kernel gives no answer, there are none.
pub(crate) fn attached_hooks(ifindex: u32) -> AttachedHooks {
    let mut hooks = AttachedHooks::default();
    let mut id = 0;
    while let Some(next) = next_link(id) {
        id = next;
        // The link can be gone again.
        let Some(link) = by_id(LINK_GET_FD_BY_ID, id).and_then(|fd| info::<64>(&fd)) else {
            continue;
        };
        if let Some(prog) = program_on(&link, ifindex) {
            let program = by_id(PROG_GET_FD_BY_ID, prog.id).and_then(|fd| info::<80>(&fd));
            hooks.count(prog.at, program.as_ref());
        }
    }
    hooks
}

const PROG_GET_FD_BY_ID: libc::c_long = 13;
const OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const LINK_GET_FD_BY_ID: libc::c_long = 30;
const LINK_GET_NEXT_ID: libc::c_long = 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    Ingress,
    Egress,
}

#[derive(Debug, PartialEq, Eq)]
struct Program {
    id: u32,
    at: At,
}

/// The program a `struct bpf_link_info` puts on the device, if it is that kind of
/// link: type, id and prog_id, then from byte 16 on what the type needs. XDP has
/// the ifindex there, TCX the ifindex and the place.
fn program_on(link: &[u8; 64], ifindex: u32) -> Option<Program> {
    const XDP: u32 = 6;
    const TCX: u32 = 11;
    const TCX_EGRESS: u32 = 47;
    let at = match (word(link, 0), word(link, 20)) {
        (XDP, _) => At::Ingress,
        (TCX, TCX_EGRESS) => At::Egress,
        _ => return None,
    };
    (word(link, 16) == ifindex).then(|| Program {
        id: word(link, 8),
        at,
    })
}

impl AttachedHooks {
    /// Count a program by the name in its `struct bpf_prog_info`. Other programs
    /// can be on the link too, the guard of an HA pair for one.
    fn count(&mut self, at: At, program: Option<&[u8; 80]>) {
        let Some(program) = program else { return };
        let name = &program[64..80];
        let name = &name[..name.iter().position(|b| *b == 0).unwrap_or(name.len())];
        self.ingress |= at == At::Ingress && name == b"velstra";
        self.egress |= at == At::Egress && name == b"velstra_egress";
    }
}

fn word(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_ne_bytes(word)
}

/// The id of the link after `id`.
fn next_link(id: u32) -> Option<u32> {
    // start_id, next_id, open_flags.
    let mut attr = [id, 0, 0];
    (bpf(LINK_GET_NEXT_ID, &mut attr)? == 0).then_some(attr[1])
}

fn by_id(command: libc::c_long, id: u32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    // id, next_id, open_flags.
    let fd = bpf(command, &mut [id, 0, 0])?;
    // SAFETY: the kernel just returned this descriptor, and nobody else has it.
    Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(i32::try_from(fd).ok()?) })
}

/// The first `N` bytes of what the kernel says about a link or a program.
fn info<const N: usize>(fd: &std::os::fd::OwnedFd) -> Option<[u8; N]> {
    use std::os::fd::AsRawFd as _;
    let mut info = [0u8; N];
    let at = (info.as_mut_ptr() as u64).to_ne_bytes();
    // bpf_fd, info_len, info.
    let mut attr = [
        u32::try_from(fd.as_raw_fd()).ok()?,
        u32::try_from(N).ok()?,
        word(&at, 0),
        word(&at, 4),
    ];
    bpf(OBJ_GET_INFO_BY_FD, &mut attr)?;
    Some(info)
}

fn bpf(command: libc::c_long, attr: &mut [u32]) -> Option<libc::c_long> {
    // SAFETY: `attr` is writable for the length given, and what it points to
    // outlives the call in every caller here.
    let result =
        unsafe { libc::syscall(libc::SYS_bpf, command, attr.as_mut_ptr(), size_of_val(attr)) };
    (result >= 0).then_some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(kind: u32, ifindex: u32, place: u32) -> [u8; 64] {
        let mut info = [0; 64];
        for (at, value) in [(0, kind), (4, 9), (8, 77), (16, ifindex), (20, place)] {
            info[at..at + 4].copy_from_slice(&u32::to_ne_bytes(value));
        }
        info
    }

    fn program(name: &str) -> [u8; 80] {
        let mut info = [0; 80];
        info[64..64 + name.len()].copy_from_slice(name.as_bytes());
        info
    }

    #[test]
    fn only_a_program_on_this_device_counts() {
        let id = 77;
        let ingress = Some(Program {
            id,
            at: At::Ingress,
        });
        let egress = Some(Program { id, at: At::Egress });
        assert_eq!(program_on(&link(6, 3, 0), 3), ingress);
        assert_eq!(program_on(&link(11, 3, 47), 3), egress);
        assert_eq!(program_on(&link(6, 4, 0), 3), None);
        // TCX on the way in, and a link of another kind with the same number.
        assert_eq!(program_on(&link(11, 3, 46), 3), None);
        assert_eq!(program_on(&link(3, 3, 47), 3), None);
    }

    #[test]
    fn only_the_programs_that_enforce_the_policy_count() {
        let mut hooks = AttachedHooks::default();
        hooks.count(At::Egress, Some(&program("velstra_ha_guar")));
        hooks.count(At::Egress, Some(&program("velstra")));
        hooks.count(At::Ingress, Some(&program("other")));
        hooks.count(At::Ingress, None);
        assert_eq!(hooks, AttachedHooks::default());
        hooks.count(At::Ingress, Some(&program("velstra")));
        hooks.count(At::Egress, Some(&program("velstra_egress")));
        assert!(hooks.ingress && hooks.egress);
    }

    #[test]
    fn a_device_nobody_has_carries_no_hooks() {
        assert_eq!(attached_hooks(u32::MAX), AttachedHooks::default());
    }
}
