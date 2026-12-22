//! Writes sets of shard files as the first inputs of the `files` target: a byte that says how many
//! files follow, then the files, which are of one length. Four sets are whole; in three a shard was
//! changed and its file written again with checksums that hold, which chance does not make: the
//! rebuild finds bytes after the data, or another digest, and the vote judges two files of a shard.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a helper that writes the first inputs: it stops at a fault"
)]

use reed_solomon_core::{DataDigest, Field, Header, SetFacts};

/// Writes the input `name` of these files into `folder`.
fn write(folder: &str, name: &str, files: &[impl AsRef<[u8]>]) {
    let mut seed = vec![u8::try_from(files.len() - 1).unwrap()];
    for file in files {
        seed.extend_from_slice(file.as_ref());
    }
    std::fs::write(format!("{folder}/{name}"), seed).unwrap();
}

/// The file of shard `index` of `data` with its byte at `place` changed.
fn changed(facts: &SetFacts, data: &[u8], index: u16, place: usize) -> Vec<u8> {
    let code = facts.code();
    let mut shard = code.split(data, &[index]).unwrap().remove(0).to_vec();
    shard[place] ^= 1;
    let file = Header::new(*facts, index).unwrap().file(&shard).unwrap();
    file.to_vec()
}

fn main() {
    let folder = std::env::args()
        .nth(1)
        .expect("the corpus folder of the `files` target");
    // A fresh checkout has no corpus folder: the folder is not kept in Git.
    std::fs::create_dir_all(&folder).unwrap();
    let sets = [
        (Field::Gf256, 2, 4_u16, 4, DataDigest::None),
        (Field::Gf256, 3, 4, 8, DataDigest::Sha256),
        (Field::Gf65536, 2, 3, 4, DataDigest::Sha256),
        (Field::Gf256, 1, 2, 2, DataDigest::None),
    ];
    for (number, (field, threshold, count, block, digest)) in sets.into_iter().enumerate() {
        let data: Vec<u8> = (0..23).map(|i| (i * 7 + number) as u8).collect();
        let facts = SetFacts::for_data(field, b"seed", threshold, &data, block, digest).unwrap();
        let indexes: Vec<u16> = (0..count).collect();
        let files = facts.files(&data, &indexes).unwrap();
        write(&folder, &format!("set-{number}"), &files);
    }
    // Two shards of twelve bytes for 23 bytes of data, and no third to compare them with: the last
    // byte is after the data, the first one is in it.
    let data: Vec<u8> = (0..23).map(|i| i * 5).collect();
    let digest = DataDigest::Sha256;
    let facts = SetFacts::for_data(Field::Gf256, b"seed", 2, &data, 4, digest).unwrap();
    let first = facts.files(&data, &[0]).unwrap().remove(0).to_vec();
    let padding = changed(&facts, &data, 1, 11);
    write(&folder, "padding", &[first.clone(), padding]);
    let other = changed(&facts, &data, 1, 0);
    write(&folder, "digest", &[first, other]);
    // Two files of shard 2 that differ, and two shards that say which of them is right.
    let facts = SetFacts::for_data(Field::Gf256, b"seed", 1, &data, 8, digest).unwrap();
    let files = facts.files(&data, &[0, 1, 2]).unwrap();
    let mut files: Vec<Vec<u8>> = files.iter().map(|file| file.to_vec()).collect();
    files.push(changed(&facts, &data, 2, 9));
    write(&folder, "dispute", &files);
}
