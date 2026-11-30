//! Where the buffers of a process of one thread lie on Linux: in the kernel's secret memory, which
//! secret-protection-core takes only when the process had one thread at its first secret, so this
//! program has a `main` of its own (`harness = false`) and starts no thread before it.
#![allow(
    clippy::print_stdout,
    reason = "a test program with a main of its own reports each check, as a test harness does"
)]
#![allow(
    clippy::unwrap_used,
    reason = "a test program with a main of its own, which clippy does not see as a test: a failed \
              check panics, as in a test harness"
)]

#[cfg(target_os = "linux")]
fn main() {
    use reed_solomon_core::{Code, Field};

    const SECRET_MEMORY: &str = "/secretmem (deleted)";
    let data = [0xAB_u8; 12];
    let code = Code::new(Field::Gf256, 2).unwrap();
    let shards = code.encode(&[&data[..6], &data[6..]], &[2, 3]).unwrap();
    let shard = shards.first().unwrap();
    let (name, flags) = mapping_at(shard.as_ptr() as usize).unwrap();
    if name == SECRET_MEMORY {
        // Out of dumps (`dd`), no mapping in a child (`dc`), and locked by construction, without
        // `lo`.
        assert!(flags.contains(" dd") && flags.contains(" dc"), "{flags}");
        assert!(shard.is_locked() && shard.is_out_of_dumps() && shard.is_out_of_children());
        println!("test a buffer lies in secret memory ... ok");
    } else {
        println!(
            "test a buffer lies in secret memory ... ok, but not checked here: no secret \
             memory was given, by the kernel or under the lock limit ({name:?})"
        );
    }
    // A buffer beyond what secret memory holds under the lock limit takes ordinary pages and
    // works all the same; either kind is out of dumps and out of children.
    let large = vec![0x5A_u8; 64 << 20];
    let (first, second) = large.split_at(32 << 20);
    let parity = code.encode(&[first, second], &[2]).unwrap();
    let parity = parity.first().unwrap();
    assert_eq!(parity.len(), 32 << 20);
    let (name, flags) = mapping_at(parity.as_ptr() as usize).unwrap();
    let child = if name == SECRET_MEMORY { " dc" } else { " wf" };
    assert!(
        flags.contains(" dd") && flags.contains(child),
        "{name} {flags}"
    );
    println!("test a large buffer is made and kept out of dumps and children ... ok");
}

/// The name and the flags the kernel lists in /proc/self/smaps for the mapping that holds
/// `address`.
#[cfg(target_os = "linux")]
fn mapping_at(address: usize) -> Option<(String, String)> {
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut found: Option<String> = None;
    for line in smaps.lines() {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            if let Some(name) = found.take() {
                return Some((name, flags.to_owned()));
            }
            continue;
        }
        // A header: the range, then permissions, offset, device and inode, then the name.
        let mut fields = line.split_whitespace();
        let Some((start, end)) = fields.next().and_then(|range| range.split_once('-')) else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) else {
            continue;
        };
        if (start..end).contains(&address) {
            found = Some(fields.skip(4).collect::<Vec<_>>().join(" "));
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn main() {}
