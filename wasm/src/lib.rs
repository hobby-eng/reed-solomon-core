//! The library on wasm32-unknown-unknown, the browser build, which `run.mjs` runs in Node: the
//! known answers of the self-test, a set written and rebuilt with its buffers in the allocator's
//! memory, one word of a card encoded, data cut into shards and joined back, a secret shared and
//! given back, and the strict mode's refusal, as a browser gives no protected stack.

use reed_solomon_core::{
    Buffer, Code, CodeError, Correction, CyclicCode, Field, ShareCheck, Sharing, protect,
    self_test, strict,
};

/// How many known answers the self-test ran, when every one held and none was left out; else 0.
/// `run.mjs` asks for exactly 17: the fields, the codes and the shard file give what independent
/// implementations give.
#[expect(
    unsafe_code,
    reason = "Node finds the export by its name, which `no_mangle` keeps"
)]
#[unsafe(no_mangle)]
pub extern "C" fn known_answers() -> u32 {
    let report = self_test();
    let total = report.checks().len();
    let passed = report.checks().iter().filter(|check| check.passed).count();
    match report.passed() && passed == total {
        true => u32::try_from(total).unwrap_or(0),
        false => 0,
    }
}

/// Six checks of a set of shards, two of them data: the length of the parity shard, the data
/// rebuilt from shards 1 and 2, a shard cut short refused, buffers that report no protection, as
/// the browser gives none, and a wrong byte put right by a correction, whose decoder keeps its
/// lists in the allocator's memory.
#[expect(
    unsafe_code,
    reason = "Node finds the export by its name, which `no_mangle` keeps"
)]
#[unsafe(no_mangle)]
pub extern "C" fn codes() -> u32 {
    let data: [&[u8]; 2] = [&[0x46, 0x91, 0x23, 0x00], &[0x24, 0x42, 0x10, 0xFF]];
    let Ok(code) = Code::new(Field::Gf256, 2) else {
        return 0;
    };
    let Ok(parity) = code.encode(&data, &[2]) else {
        return 0;
    };
    let Some(parity) = parity.first() else {
        return 0;
    };
    let mut passed = u32::from(parity.len() == 4);
    let Some(second) = data.get(1) else {
        return 0;
    };
    let rebuilt = code.rebuild(&[(1, second), (2, parity.as_slice())], &[0]);
    passed += u32::from(
        rebuilt.is_ok_and(|shards| shards.first().map(Buffer::as_slice) == data.first().copied()),
    );
    let short = parity.as_slice().get(..2).unwrap_or_default();
    passed += u32::from(matches!(
        code.rebuild(&[(1, second), (2, short)], &[0]),
        Err(CodeError::Length | CodeError::Buffer)
    ));
    passed += u32::from(!parity.is_locked() && !parity.is_out_of_dumps());
    passed += u32::from(!parity.is_out_of_children());
    passed + corrected(&code, &data)
}

/// 1 when a correction finds a byte made wrong in the first data shard, of four shards, two of
/// them parity, and puts it right; else 0.
fn corrected(code: &Code, data: &[&[u8]; 2]) -> u32 {
    let Ok(parity) = code.encode(data, &[2, 3]) else {
        return 0;
    };
    let [first, second] = data.map(<[u8]>::to_vec);
    let mut shards = [first, second]
        .into_iter()
        .chain(parity.iter().map(|shard| shard.as_slice().to_vec()));
    let (Some(mut first), Some(mut second), Some(mut third), Some(mut fourth)) =
        (shards.next(), shards.next(), shards.next(), shards.next())
    else {
        return 0;
    };
    if let Some(byte) = first.get_mut(1) {
        *byte ^= 0x5A;
    }
    let mut given = [
        (0, first.as_mut_slice()),
        (1, second.as_mut_slice()),
        (2, third.as_mut_slice()),
        (3, fourth.as_mut_slice()),
    ];
    let fixed = matches!(code.correct(&mut given), Ok(Correction::Corrected(_)));
    u32::from(fixed && data.first().is_some_and(|original| first == *original))
}

/// Three checks of one word of MHFE-REPAIR-1's card in numbers and in bytes: its first repair word,
/// the same repair words both ways, and a symbol outside the field refused.
#[expect(
    unsafe_code,
    reason = "Node finds the export by its name, which `no_mangle` keeps"
)]
#[unsafe(no_mangle)]
pub extern "C" fn words() -> u32 {
    let card: [u16; 12] = [
        0x371, 0x6CE, 0x220, 0x11D, 0x2DB, 0x73E, 0x12B, 0x7C6, 0x7D5, 0x7AF, 0x6A9, 0x453,
    ];
    let Ok(code) = CyclicCode::new(Field::Gf2048, 12, 4, 1, 1) else {
        return 0;
    };
    let mut parity = [0; 4];
    if code.words().encode_word(&card, &mut parity).is_err() {
        return 0;
    }
    let mut passed = u32::from(parity.first() == Some(&0x52C));
    let bytes: [u8; 24] = card
        .map(u16::to_be_bytes)
        .concat()
        .try_into()
        .unwrap_or([0; 24]);
    let made = code.encode_word(&bytes);
    let numbers = parity.map(u16::to_be_bytes).concat();
    passed += u32::from(made.is_ok_and(|made| *made == *numbers));
    let mut outside = card;
    if let Some(word) = outside.first_mut() {
        *word = 0x800;
    }
    let refused = code.words().encode_word(&outside, &mut parity);
    passed + u32::from(refused == Err(CodeError::Symbol))
}

/// Three checks of seven bytes cut into three shards of three bytes and two more: the length of a
/// shard, the data joined back from shards 1, 3 and 4, and a length the shards do not hold
/// refused.
#[expect(
    unsafe_code,
    reason = "Node finds the export by its name, which `no_mangle` keeps"
)]
#[unsafe(no_mangle)]
pub extern "C" fn pieces() -> u32 {
    let Ok(code) = Code::new(Field::Gf256, 3) else {
        return 0;
    };
    let Ok(set) = code.split(b"abcdefg", &[0, 1, 2, 3, 4]) else {
        return 0;
    };
    let mut passed = u32::from(code.shard_len(7) == Some(3) && set.iter().all(|s| s.len() == 3));
    let shard = |at: usize| set.get(at).map_or(&[][..], Buffer::as_slice);
    let given = [(1, shard(1)), (3, shard(3)), (4, shard(4))];
    passed += u32::from(code.join(&given, 7).is_ok_and(|data| *data == *b"abcdefg"));
    passed + u32::from(code.join(&given, 6).err() == Some(CodeError::Length))
}

/// Four checks of Shamir's sharing in the field of AES: the secret of three shares in the form
/// `vsss-rs` writes, computed apart from it and from this crate (`HAND_SHARES` of
/// tests/suite/shares.rs), a key shared with a digest and given back by two shares, a damaged share
/// refused, and a share numbered 0 refused.
#[expect(
    unsafe_code,
    reason = "Node finds the export by its name, which `no_mangle` keeps"
)]
#[unsafe(no_mangle)]
pub extern "C" fn sharing() -> u32 {
    let Ok(aes) = Field::binary(8, Some(0x11B)) else {
        return 0;
    };
    let (Ok(three), Ok(two)) = (
        Sharing::new(aes, 3, ShareCheck::None),
        Sharing::new(aes, 2, ShareCheck::Digest),
    ) else {
        return 0;
    };
    let hand: [(u16, &[u8]); 3] = [
        (1, &[0x42, 0xE8, 0x33, 0xBB]),
        (2, &[0x11, 0x4E, 0xC6, 0xEC]),
        (3, &[0x00, 0x6C, 0xF5, 0xA8]),
    ];
    let mut passed = u32::from(
        three
            .secret(&hand)
            .is_ok_and(|s| *s == [0x53, 0xCA, 0x00, 0xFF]),
    );
    let Ok(shares) = two.share(
        b"a key of the browser",
        |random| random.fill(0x5A),
        &[1, 2, 3],
    ) else {
        return 0;
    };
    let share = |at: usize| shares.get(at).map_or(&[][..], Buffer::as_slice);
    let pair = [(3, share(2)), (1, share(0))];
    passed += u32::from(
        two.secret(&pair)
            .is_ok_and(|s| *s == *b"a key of the browser"),
    );
    let mut damaged = share(1).to_vec();
    if let Some(byte) = damaged.first_mut() {
        *byte ^= 1;
    }
    let bad = [(2, damaged.as_slice()), (1, share(0))];
    passed += u32::from(two.secret(&bad).err() == Some(CodeError::Check));
    let posing = [(0, share(0)), (1, share(0))];
    passed + u32::from(two.secret(&posing).err() == Some(CodeError::Index))
}

/// Seven checks of the strict mode, which a browser cannot give its protected stack: a work area
/// and an empty buffer are refused as unprotected, the empty buffer counts as guarded, a word,
/// data and a secret to share in a work area are refused, and a shard built in place is refused
/// with its output left as it was.
#[expect(
    unsafe_code,
    reason = "Node finds the export by its name, which `no_mangle` keeps"
)]
#[unsafe(no_mangle)]
pub extern "C" fn strict() -> u32 {
    let Ok(code) = strict::Code::new(Field::Gf256, 1) else {
        return 0;
    };
    let Some(secret) = protect::WorkArea::new(1) else {
        return 0;
    };
    let empty = Buffer::default();
    let mut passed = u32::from(matches!(
        code.encode(&[&secret], &[0]),
        Err(CodeError::Unprotected)
    ));
    passed += u32::from(strict::Held::guarded(&empty));
    passed += u32::from(matches!(
        code.encode(&[&empty], &[0]),
        Err(CodeError::Unprotected)
    ));
    let Ok(cyclic) = strict::CyclicCode::new(Field::Gf2048, 1, 1, 1, 1) else {
        return 0;
    };
    let Some(word) = protect::WorkArea::new(2) else {
        return 0;
    };
    passed += u32::from(matches!(
        cyclic.encode_word(&word),
        Err(CodeError::Unprotected)
    ));
    passed += u32::from(matches!(
        code.split(&secret, &[0]),
        Err(CodeError::Unprotected)
    ));
    let Ok(sharing) = strict::Sharing::new(Field::Gf256, 1, ShareCheck::Digest) else {
        return 0;
    };
    passed += u32::from(matches!(
        sharing.share(&secret, |_| (), &[1]),
        Err(CodeError::Unprotected)
    ));
    let mut weights = [0; 1];
    let (Ok(sources), Some(mut out)) =
        (code.sources(&[0], &mut weights), protect::WorkArea::new(1))
    else {
        return 0;
    };
    out.as_mut_slice().fill(0xEE);
    let refused = sources.build(1, &[&secret], &mut out) == Err(CodeError::Unprotected);
    passed + u32::from(refused && out.as_slice() == [0xEE])
}
