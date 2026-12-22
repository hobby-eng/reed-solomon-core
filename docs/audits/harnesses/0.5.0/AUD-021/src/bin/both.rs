fn main() {
    println!(
        "sizes {} hash {:016x}",
        aud021::both::sizes(),
        aud021::both::run(60_000)
    );
}
