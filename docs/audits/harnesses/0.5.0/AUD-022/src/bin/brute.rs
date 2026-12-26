//! Runs every comparison of the library but `large`, or the one named, with the seed given.
fn main() {
    let which = std::env::args().nth(1).unwrap_or_default();
    let seed = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    for (name, run) in aud022::brute::ALL {
        if which.is_empty() && *name != "large" || which == *name {
            let start = std::time::Instant::now();
            println!("{name}: {} ({:.1?})", run(seed), start.elapsed());
        }
    }
}
