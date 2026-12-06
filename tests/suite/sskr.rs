//! Shamir's sharing as SSKR does it, by the code of the field of AES: bc-shamir puts the secret at
//! point 255, a digest at 254 and its random shares from point 0, and SSKR shares the secret among
//! groups, then each group's share among its members. The code gives the secrets and digests of
//! their published shares, and the same shares from the same points.

use crate::support::plain;
use reed_solomon_core::{Code, Field};
use sha2::{Digest as _, Sha256};

fn aes() -> Field {
    Field::binary(8, Some(0x11B)).unwrap()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The bytes bc-shamir's tests take for random: 0, 17, 34, … from the start of each request.
fn fake(count: usize) -> Vec<u8> {
    (0..count).map(|i| (i * 17) as u8).collect()
}

/// HMAC-SHA256 (RFC 2104) with a key of at most 64 bytes, as bc-shamir makes its digest.
fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0; 64];
    block[..key.len()].copy_from_slice(key);
    let pad = |byte: u8| block.map(|b| b ^ byte);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5C))
        .chain_update(inner)
        .finalize()
        .into()
}

/// One test of bc-shamir 0.13.0: `split_secret(k, n, secret)` with its fake generator gave
/// `shares`, numbered 0 to n − 1.
fn same_as_bc_shamir(k: usize, secret: &str, shares: &[&str]) {
    let (secret, shares): (Vec<u8>, Vec<Vec<u8>>) =
        (hex(secret), shares.iter().map(|s| hex(s)).collect());
    let code = Code::new(aes(), k).unwrap();
    let numbered: Vec<(u16, &[u8])> = (0..).zip(shares.iter().map(Vec::as_slice)).collect();
    // Any k shares give the secret at 255 and the digest at 254: four bytes of the HMAC keyed by
    // the rest, which the generator wrote after the random shares.
    for first in 0..=shares.len() - k {
        let made = plain(
            code.rebuild(&numbered[first..first + k], &[255, 254])
                .unwrap(),
        );
        assert_eq!(made[0], secret, "{k} {first}");
        let digest = &made[1];
        assert_eq!(digest[4..], fake(secret.len() - 4));
        assert_eq!(digest[..4], hmac(&digest[4..], &secret)[..4]);
    }
    // From the points bc-shamir starts from, the code makes every share it made.
    let mut digest = fake(secret.len());
    digest.rotate_right(4);
    let tag = hmac(&digest[4..], &secret);
    digest[..4].copy_from_slice(&tag[..4]);
    let random: Vec<Vec<u8>> = (0..k - 2).map(|_| fake(secret.len())).collect();
    let mut points: Vec<(u16, &[u8])> = (0..).zip(random.iter().map(Vec::as_slice)).collect();
    points.extend([(254, digest.as_slice()), (255, secret.as_slice())]);
    let targets: Vec<u16> = (0..shares.len() as u16).collect();
    assert_eq!(plain(code.rebuild(&points, &targets).unwrap()), shares);
}

#[test]
fn the_code_makes_the_shares_of_bc_shamir_3_of_5() {
    same_as_bc_shamir(
        3,
        "0ff784df000c4380a5ed683f7e6e3dcf",
        &[
            "00112233445566778899aabbccddeeff",
            "d43099fe444807c46921a4f33a2a798b",
            "d9ad4e3bec2e1a7485698823abf05d36",
            "0d8cf5f6ec337bc764d1866b5d07ca42",
            "1aa7fe3199bc5092ef3816b074cabdf2",
        ],
    );
}

#[test]
fn the_code_makes_the_shares_of_bc_shamir_2_of_7() {
    same_as_bc_shamir(
        2,
        "204188bfa6b440a1bdfd6753ff55a8241e07af5c5be943db917e3efabc184b1a",
        &[
            "2dcd14c2252dc8489af3985030e74d5a48e8eff1478ab86e65b43869bf39d556",
            "a1dfdd798388aada635b9974472b4fc59a32ae520c42c9f6a0af70149b882487",
            "2ee99daf727c0c7773b89a18de64497ff7476dacd1015a45f482a893f7402cef",
            "a2fb5414d4d96ee58a109b3ca9a84be0259d2c0f9ac92bdd3199e0eed3f1dd3e",
            "2b851d188b8f5b3653659cc0f7fa45102dadf04b708767385cd803862fcb3c3f",
            "a797d4a32d2a39a4aacd9de48036478fff77b1e83b4f16a099c34bfb0b7acdee",
            "28a19475dcde9f09ba2e9e881979413592027216e60c8513cdee937c67b2c586",
        ],
    );
}

/// The shares sskr 0.12.0 wrote in its test "2 of 2 groups, 2 of 3 members in each", with
/// bc-shamir's fake generator: five bytes of metadata (identifier, groups, group and its member
/// threshold, member), then the value.
const SSKR_GROUPS: [&str; 6] = [
    "0011110100ce5cce1ad9fe9cefa4707449576e8eadfc7d107c5a9e812b21f80aeca635cacd",
    "001111010184190ee2fcc276947ad68a6eef10694c784811720d350b061029440281a5a550",
    "00111101025ad655f193865319032793073c925b74ef171260f4d38e714341962be80e14ec",
    "00111111004d741d38fcc276947ad68a6eef10694c784811720d350b061029440281a5a550",
    "0011111101b39fde657f5bfe7d5dd8756d20a28c322ea751df1156f0b3e4e3429182843b1c",
    "0011111102aab98082e1eb7d5d34ca6f686a6fb8b0d48d913335f3e677e3a6483f87e782c8",
];

#[test]
fn the_code_opens_the_shares_of_sskr_in_groups() {
    let shares: Vec<Vec<u8>> = SSKR_GROUPS.iter().map(|s| hex(s)).collect();
    let code = Code::new(aes(), 2).unwrap();
    // The members SSKR's test took: 0 and 1 of the first group, 0 and 2 of the second.
    let mut groups = Vec::new();
    for picked in [[0, 1], [3, 5]] {
        let members: Vec<(u16, &[u8])> = picked
            .iter()
            .map(|&i| (u16::from(shares[i][4] & 0x0F), &shares[i][5..]))
            .collect();
        let group = u16::from(shares[picked[0]][3] >> 4);
        groups.push((
            group,
            plain(code.rebuild(&members, &[255]).unwrap()).remove(0),
        ));
    }
    let given: Vec<(u16, &[u8])> = groups.iter().map(|(g, s)| (*g, s.as_slice())).collect();
    let secret = plain(code.rebuild(&given, &[255]).unwrap()).remove(0);
    assert_eq!(
        secret,
        hex("204188bfa6b440a1bdfd6753ff55a8241e07af5c5be943db917e3efabc184b1a")
    );
}
