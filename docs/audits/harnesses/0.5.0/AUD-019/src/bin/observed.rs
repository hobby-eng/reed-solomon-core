//! What a process sees of the protection crate through this one, as findings DOC005, DOC006 and
//! DOC008 and the guard of ARC007 state it: `observed kept`, `observed limit`, `observed given`,
//! on Linux with the feature `protect`. Exit code 1: the behaviour is another one.
#[cfg(not(all(feature = "protect", target_os = "linux")))]
fn main() {
    eprintln!("needs --features protect on Linux");
    std::process::exit(2);
}

#[cfg(all(feature = "protect", target_os = "linux"))]
fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("kept") => seen::kept(),
        Some("limit") => seen::limit(),
        Some("given") => seen::given(),
        _ => std::process::exit(2),
    }
}

#[cfg(all(feature = "protect", target_os = "linux"))]
mod seen {
    use reed_solomon_core::protect::{self, Guarantee, Secret, WorkArea};
    use reed_solomon_core::strict::{self, Held};
    use reed_solomon_core::{Code, CodeError, Field};

    fn code() -> Code {
        Code::new(Field::Gf256, 2).unwrap()
    }

    /// Mappings of the kernel's secret memory.
    fn secret_maps() -> usize {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        maps.lines()
            .filter(|line| line.contains("/secretmem"))
            .count()
    }

    /// One thread: the pages are secret memory, and some stay after the last buffer is dropped.
    pub fn kept() {
        let many: Vec<u16> = (2..42).collect();
        let made = code().encode(&[&[1; 16], &[2; 16]], &many).unwrap();
        let held = secret_maps();
        drop(made);
        let dropped = secret_maps();
        let _ = protect::lockable_bytes();
        let asked = secret_maps();
        println!("held {held}, after the drop {dropped}, after lockable_bytes {asked}");
        assert_eq!((held, dropped, asked), (40, 16, 0));
    }

    fn soft_limit() -> String {
        let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
        let line = limits
            .lines()
            .find(|line| line.starts_with("Max locked"))
            .unwrap();
        line.split_whitespace().nth(3).unwrap().to_owned()
    }

    /// Started with a soft lock limit below the hard one, which the first buffer raises.
    pub fn limit() {
        let before = soft_limit();
        let code = code();
        let made = soft_limit();
        drop(code.encode(&[&[1; 16], &[2; 16]], &[2]).unwrap());
        let after = soft_limit();
        println!("before {before}, after Code::new {made}, after encode {after}");
        assert!(
            before == made && made != after,
            "start it with a soft limit below the hard one"
        );
    }

    /// Under a small hard limit: an owned buffer that is not locked is refused by a strict call,
    /// and strict work of the program around that call does not hear of it.
    pub fn given() {
        // A second thread: the pages then come from ordinary memory, under the one lock limit.
        std::thread::spawn(|| std::thread::park());
        let strict_code = strict::Code::new(Field::Gf256, 1).unwrap();
        let locked = Secret::zeroed(16);
        assert!(Held::guarded(&locked));
        let mut fillers = Vec::new();
        for size in [64 * 1024, 4096] {
            loop {
                let filler = WorkArea::new(size).unwrap();
                if !filler.is_locked() {
                    break;
                }
                fillers.push(filler);
                assert!(fillers.len() < 4096, "start it with a hard limit of 4 MiB");
            }
        }
        let loose = Code::new(Field::Gf256, 1)
            .unwrap()
            .encode(&[&[7; 70_000]], &[1])
            .unwrap();
        assert!(!Held::guarded(&loose[0]));
        fillers.truncate(8);
        assert!(strict_code.encode(&[&locked], &[1]).is_ok());
        assert_eq!(
            strict_code.encode(&[&loose[0]], &[1]).err(),
            Some(CodeError::Unprotected)
        );
        let all = &[
            Guarantee::Locked,
            Guarantee::OutOfDumps,
            Guarantee::OutOfChildren,
        ];
        let outer = protect::strict(all, 1 << 20, || {
            let inner = strict_code.encode(&[&loose[0]], &[1]).err();
            (inner, protect::strict_refused().is_none())
        });
        println!("the call and the work around it: {outer:?}");
        assert_eq!(outer.unwrap(), (Some(CodeError::Unprotected), true));
    }
}
