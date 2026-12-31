# How reed-solomon-core works

The crate uses two Reed–Solomon constructions. Shard files use polynomial evaluation. Formats such as QR codes prescribe a cyclic generator instead. Both can recover lost symbols and correct wrong ones, but they generally produce different parity bytes. For Rust signatures, return values and examples, see the [API description](API.md).

- [Fields and interpolation](#the-code)
- [Correction and erasures](#correcting-wrong-symbols)
- [Cyclic generator and decoding](#the-cyclic-code)
- [Shard file version 1](#the-shard-file)
- [Recovery and voting across files](#a-set-from-its-files)
- [Memory and work](#memory-and-work)
- [Secrets in memory](#secrets-in-memory)
- [Measurements](#measured-time) and [tests](#self-test-and-tests)

## The code

Each column across the k data shards defines a polynomial of degree below k. Shard i stores its value at field element i. The first k shard indexes hold the original data. Any k distinct points fix the polynomial, so issuing a new shard never changes the earlier ones.

For source points xᵢ and target t, the interpolation weights are

```text
Lᵢ(t) = ∏ⱼ≠ᵢ (t − xⱼ) / (xᵢ − xⱼ)
shard(t) = Σᵢ Lᵢ(t) · shard(xᵢ).
```

Subtraction is XOR. Weights depend only on the indexes. Preparing k source weights takes k(k − 1) multiplications and k field inversions. The same weights serve every column. A target that matches a source can be copied. This construction gives the same systematic coefficients as a Vandermonde matrix normalized on its first k rows.

Shamir's sharing of a secret is this code with the secret as shard 0 and random data shards 1 to k − 1. Values at k points fix the polynomial, and with the k − 1 random values uniform, any k − 1 other points are uniform too, whatever the secret: fewer than k shares tell nothing of it but its length, which follows from that of a share. The shares are the shards at points 1 and above; the secret comes back by interpolation at point 0. In the field of AES this is the scheme of `vsss-rs`, which picks the coefficients of the polynomial rather than its values, so both give the same secret from the same shares. SSKR, through bc-shamir, puts the secret at point 255, a digest made by HMAC-SHA256 at 254 and its random shares from point 0; the code gives the secrets and digests of bc-shamir's published shares and makes the same shares from the same points, and it opens SSKR's shares in groups (tests/suite/sskr.rs). `Sharing` lays its points out as `vsss-rs` does, so its shares and SSKR's do not combine.

With a digest, shard 0 is the secret followed by the first bytes of SHA-256(`reed-solomon-core shared secret 1` ‖ 0x00 ‖ secret), whole symbols of at least 32 bits, each keeping the bits of the field. The digest is shared with the secret, so k − 1 shares tell nothing of it either. Opening shares checks the spares against the first k, then the digest against the secret. A report names wrong shares from the code's plan, two spares for each; with a digest and exactly one spare it leaves out one share at a time, and names the one share whose absence lets the rest agree, or none where that holds for more than one. The named shares are the wrong ones while no more are wrong than that. Beyond it the rest can agree on another polynomial and a right share is named: in a 3 of 4 sharing with a digest, the holders of shares 3 and 4 who add c·x·(x − 1) to them, c not 0, which is 0 at 0 and at 1, leave the secret and its digest as they were, and the report names the share numbered 2. In groups, the secret is shared among the groups and each group's share among its members; a group's share comes back from its members, and the secret from the groups' shares.

Data of any length is cut into k shards of ⌈length / k⌉ bytes, rounded up to whole symbols, padded with zeros from its end to the end of the last shard, so that a shard past the data is all zeros. Joining rebuilds the data shards and refuses padding that is not zeros, which data of another length or a wrong shard leaves; zeros past the data pass for padding, so the program keeps the exact length.

## Fields

| Field                    | Symbol representation                                   | Arithmetic                                                              |
| ------------------------ | ------------------------------------------------------- | ----------------------------------------------------------------------- |
| GF(256)                  | One byte                                                | Binary polynomial modulo 0x11D.                                         |
| GF(65,536)               | Two bytes, high first                                   | A pair of GF(256) elements, high·x + low, reduced modulo x² + 2x + 128. |
| GF(2,048)                | Two bytes, high first, value below 2,048                | Binary polynomial modulo 0x805.                                         |
| Binary field of degree m | One byte for m = 2…8, two big-endian bytes for m = 9…16 | Binary polynomial modulo the selected irreducible polynomial.           |

The point code supports at most 2ᵐ distinct shard indexes. A custom polynomial is given with its leading term and must have degree m and be irreducible, which no polynomial of degree 1 to m / 2 divides. The cyclic code also needs it primitive, so that x generates every nonzero element; the polynomial of AES, 0x11B, is irreducible, and x has the order 51 in its field. The standard degree-8 and degree-11 polynomials select the named GF(256) and GF(2,048) variants. A degree-16 binary field and the named composite field use different representations. The wire format below accepts only the two designated byte-oriented fields.

## Correcting wrong symbols

Let m denote the distinct shards available at a column, r = m − k, and uᵢ the reciprocal of the product of differences from xᵢ to the other m − 1 points. A valid column has r zero syndromes.

```text
Sⱼ = Σᵢ uᵢ · xᵢʲ · symbolᵢ,    0 ≤ j < r.
```

For a damaged column these are the power sums of its errors. Berlekamp–Massey finds a recurrence of length L. The decoder evaluates its characteristic polynomial at all supplied points and requires L distinct roots and 2L ≤ r. Shard zero is a valid error location. It gives a zero constant term in the degree-L characteristic polynomial. Synthetic division of the product of the root factors recovers the error magnitudes. The decoder verifies them against every syndrome.

### Gaps at known places and a plan of changes

For s marked locations build G(X) = ∏(X − xᵢ), with coefficients g₀ through gₛ. The transformed syndromes Tⱼ = Σᵢ gᵢ Sⱼ₊ᵢ, for 0 ≤ j < r − s, contain only contributions from unknown errors because G vanishes at the marks. The decoder locates these errors and then solves for all e + s magnitudes. Each unknown error costs two spare symbols and each mark costs one. A marked position is reported even when the proposed replacement equals the supplied symbol.

The guaranteed radius is **2e + s ≤ r at each column**. Exactly k unmarked symbols give no redundancy to check. Outside the radius the decoder may return an unresolved column or find a different valid word. A trusted digest or authentication tag is needed to establish which data was intended.

Correction scans first and writes only after all columns have a solution. A preview stores changes in symbol order, then in input-shard order. Its protected or wipe-on-drop buffer has a 32-byte fingerprint followed by 24-byte records. The fingerprint binds the input to the construction and field parameters, shard indexes or positions, lengths, order and bytes. Applying a plan rechecks its fingerprint and each substitution before the first write. Two lists compared with `==` are read whole, values and fingerprints, on the caller's stack, which with `protect` is cleared after, best effort: lists with the same changes for other shards differ there, while `get` and `strict::values` show only that the changes agree. [Plan and result types](API.md#plan-and-apply-corrections).

## The cyclic code

A word of length n has d data places followed by p parity places. The first data symbol is the highest coefficient. For β = α^root_step the generator and check symbols are

```text
g(x) = ∏ᵢ₌₀…ₚ₋₁ (x + β^(first_root + i))
parity(x) = data(x) · xᵖ mod g(x).
```

The positive data and parity counts must fit within the order of β, which is (2ᵐ − 1) / gcd(root_step, 2ᵐ − 1) for a primitive α. The implementation takes for α the element written as the number 2. In a binary field that is x, which generates the field when its polynomial is primitive; every such field is supported, those of degree 16 included. In the composite GF(65,536), whose x is 0x0100, the number 2 lies in the subfield GF(256) and has only 255 powers. Other elements generate that field, but the implementation offers no choice of α and refuses it. QR uses first root 0 and step 1 in GF(256). MHFE-REPAIR-1 uses first root 1 and step 1 in GF(2,048).

Place i has locator X = β^(n − 1 − i). The decoder evaluates the word at each generator root, treats specified erasures as zero and forms their locator Γ(z) = ∏(1 + Xz). Berlekamp–Massey finds the remaining error locator Λ. The combined locator Ψ = ΛΓ must have the expected number of distinct roots among the n places. For Ω = SΨ mod zᵖ, Forney’s formula gives each magnitude as X^(1 − first_root) Ω(X⁻¹) / Ψ′(X⁻¹). All resulting syndromes must vanish. The same bound 2e + s ≤ p applies to each word. The solved word does not depend on what the erased places held, though the code reads some of them. `CyclicWords::correct_word` reads no erased place: it leaves them out of the syndromes and writes the solved symbol over them, though a compiler may still load such a symbol. `CyclicCode` leaves the shards lost whole out of the syndromes. A symbol marked in a shard that is not lost enters the syndromes with the rest of its shard, a stripe of words at a time, and its share is taken out again before the word is solved, so it must hold an element of the field. `CyclicCode::correct` reads what a lost shard holds when it writes the solved symbols there. A plan made for marked shards still holds what it observed: its fingerprint covers the shards' bytes, and a filled change records the symbol that was there, which `Changes::values` shows.

## The shard file

Version 1 stores one shard per file. Each integer is big-endian.

```text
header | block 0, CRC | block 1, CRC | … | identical header | trailer
```

### The header

| Offset        | Bytes   | Meaning                                                                   |
| ------------- | ------- | ------------------------------------------------------------------------- |
| 0             | 4       | ASCII SHRD (53 48 52 44 hex).                                             |
| 4             | 1       | Version 1.                                                                |
| 5             | 1       | Field ID 1 for GF(256), 2 for the composite GF(65,536). ID 3 is reserved. |
| 6             | 1       | Bit 0 signals SHA-256. All other bits are zero.                           |
| 7             | 1       | Identifier length I, from 1 to 32.                                        |
| 8             | I       | Application-chosen set identifier.                                        |
| 8 + I         | 4       | Threshold k, from 1 to the field order.                                   |
| 12 + I        | 4       | Shard index, strictly below the field order.                              |
| 16 + I        | 8       | Original data length in bytes.                                            |
| 24 + I        | 4       | Positive block size in bytes, aligned to a whole symbol.                  |
| 28 + I        | 0 or 32 | Optional SHA-256 of the original data.                                    |
| Final 4 bytes | 4       | CRC-32C over all preceding header bytes.                                  |

The header length H is 33–96 bytes. Files in one set share every set fact, including lengths and digest. Only the shard index and the header CRC derived from it can differ. `SetFacts::new` takes a digest as given, for facts known otherwise, such as those of a header that was read; `Header::file` and `Header::file_into` write the facts they are given beside any shard, so files written one by one can state a digest the data does not have.

### Blocks, the second header and the trailer

Divide the data length by k, round up, then round up to a whole symbol to get shard length S. Split the data into consecutive S-byte chunks and zero-pad unused bytes. There are B = ⌈S / block_size⌉ blocks per shard. Empty data has zero blocks. A final short block carries its own checksum.

The four-byte block CRC covers the header’s four CRC bytes followed by the four-byte block number (starting at zero) and the payload of that block. After the second header, the 12-byte trailer consists of ASCII SHRT, H as a four-byte integer, and a four-byte CRC of those first eight bytes. File length is 2H + S + 4B + 12.

CRC-32C uses polynomial 0x1EDC6F41, reflected input and output, and 0xFFFFFFFF for both initialization and final XOR. The check value for ASCII “123456789” is 0xE3069283. At most 2³² blocks fit because the last block number is 0xFFFFFFFF. File length must fit u64. With a digest, data length must be below 2⁶¹ bytes. Size arithmetic uses wider intermediates before narrowing.

### Reading

The reader inspects the start and the physical end without scanning for signatures inside the payload. An end header qualifies as sound only if its trailer validates and its own sizes describe that exact file length. A version-1 header with an unknown flag or field needs a valid checksum to count as unsupported. A future version can have a different layout, so the magic and version byte alone identify it.

| Start \ end     | sound                               | unsupported     | another version       | damaged     | absent       |
| --------------- | ----------------------------------- | --------------- | --------------------- | ----------- | ------------ |
| sound           | the same: read; different: conflict | read, see below | read                  | read        | read         |
| unsupported     | conflict                            | unsupported     | unsupported           | unsupported | unsupported  |
| another version | read                                | unsupported     | version, of the start | version     | version      |
| damaged         | read                                | unsupported     | version, of the end   | damaged     | damaged      |
| absent          | read                                | unsupported     | version, of the end   | damaged     | unrecognized |

A sound start also determines the expected position of the duplicate header. A different header classified as sound or unsupported there causes a conflict. A version-1 duplicate with a valid CRC and invalid parameters, such as a zero threshold, is damaged. An ordinary appended tail is reported as extra bytes. A different sound header and trailer at the new physical end that exactly describe the extended file can also cause a conflict. A sound end copy can recover a damaged start when the file has the expected length.

Each complete block with a matching CRC is intact. A complete block with a wrong CRC is damaged. An incomplete payload or checksum is missing. These rules also apply to truncated files. CRC detects accidental damage. An adversary able to replace the contents can recompute both CRC and the optional SHA-256 in the header.

### A set from its files

The reader groups files by the full set facts. Two sets with the same identifier and different facts remain separate. For each block, each shard index contributes at most one holder. Disagreeing checksum-valid copies of the same index put that shard in dispute for that block. Reading caches checksum results. A mapped input must remain unchanged while the pile or a derived set is in use.

The lowest k available holder indexes provide the interpolation basis for that block. Exactly k holders leave nothing to compare. With more, each extra holder must agree. A mismatch identifies which shards differ from the basis, which may itself contain a wrong shard. Different blocks may use different holders. Reconstruction verifies zero padding and any declared digest over exactly the original data length. Repairing one or more shard files preserves the declared digest without performing that whole-data check.

### Voting

Of m undisputed holders, let w disagree with a candidate word and let u count disputed shard indexes for which no copy supports it. The vote accepts a candidate when **2w + u ≤ m − k**. Duplicate copies never add witnesses. A competing word agrees with fewer than k of the agreeing holders and cannot collect enough other witnesses to beat this candidate. If the evidence does not meet the rule, the block can remain undecided. A vote changes no input and identifies files by their original positions.

For speed, the decoder remembers the locations of disagreeing holders within each block. It checks each nonzero syndrome sequence against their recurrence before doing another search. A search can enlarge the list. The block is abandoned when the list exceeds ⌊(m − k)/2⌋ or a search fails.

## Memory and work

Point correction processes stripes of syndromes of at most 4 MiB. Field elements, weights, factors, counters and scratch add a term that depends on shard count. The reported decoder bound counts requested working storage. Process RSS also includes page rounding, guard mappings, allocator overhead and caller-owned data. Cyclic correction reuses its syndrome and search buffers between passes and prepares erasure metadata before each pass. Its caller-buffer search uses 10(p + 1) elements of type u16. Verification evaluates the contribution of every located error or erasure to every syndrome.

Splitting copies the data into one buffer of k shard lengths before encoding. Joining requests the data length and one shard length for the shards that reach past the data. Encoding, rebuilding and splitting return one buffer of a shard length per target; checking redundancy compares 256 bytes at a time.

File writers and rebuilders process one block at a time. The set writer may also allocate padding buffers for the tails of data shards. For b = min(block_size, shard_length), it requests one b-byte result block and (k − whole)·b bytes for tails, where whole counts complete data shards. A pile stores a per-file bitmap of intact blocks. Conflicting copies can also require a per-shard dispute bitmap and the positions of the files involved.

Only the calls that rebuild, repair or vote on a set of files take a limit of work; `Code::correct`, `Code::plan` and `Sharing::report` take none. For m shards of s symbols, r = m − k of them spare, `correct` and `plan` cost on the order of m² to prepare their weights and r·m·s for the syndromes, and each column with an error a search on the order of r² + r·m on top. `Sharing::report` with a digest and one spare share opens k + 1 shares once without each of them, on the order of k²·(k + s); with two spare shares or more it makes no such pass, as the code alone names what the pass would find. A program that takes shards or shares from outside bounds their number and length first.

### Work limits for file sets

These steps are accounting units. Preparing interpolation from the k lowest holders costs k² on the first block and whenever the basis changes. For a block of s symbols, synthesizing a missing target or comparing an extra holder costs k(s + 64). Copying an available block adds zero. Batch repairs can share the basis and comparisons.

For a vote write r = m − k, t = ⌊r/2⌋ and d for the number of disputed shard indexes. Blocks with too few holders establish no candidate.

- With r ≥ 1, syndromes cost rm(s + 64). Preparing weights costs m² when the holders differ from the last block that used weights. Blocks with m ≤ k leave that cache intact.
- With t ≥ 1, a disagreeing column costs r(t + 1). Searching it costs a further (4m + 64)(r + 1). At most min(s, t + 1) columns need searching. With t = 0 the first disagreement ends the block without a column charge.
- Comparing disputed indexes costs k² + dk(s + 64) when d > 0, m ≥ k and the holders establish a candidate.

The estimate assumes every column disagrees and all possible searches and dispute checks are needed. The actual count can be lower. It is charged per disputed index: comparing every physical copy of a block, duplicates of one index included, and the survey a pile makes of its files before a limit applies take time that grows with the number of files and copies outside it, so a program that takes sets from outside limits the number of files it accepts as well as the steps. In the five-file test with k = 3 and a two-symbol block, one wrong file costs 945 steps against a bound of 1,197. CRC scans, copying and SHA-256 take time outside this count, and so does memory. Only a block with a spare holder searches: a vote keeps one search across such blocks while their number of holders stays the same, and when the holders change it computes only their weights again; a block without a spare holder leaves the search as it was. When the number of holders of a searching block differs from the last one's, the vote makes a new search with two buffers of its own, which with `protect` are pages of their own; a buffer of a page or less takes a page the protection crate keeps, wiped and locked, while a larger one costs system calls to map, lock and unmap, so a pile whose searching blocks alternate between two numbers of holders pays those calls at each of them, and blocks without a search in between change nothing. Every nonempty `Buffer` with `protect` on a native system is a mapping of its own, so a call that makes tens of thousands of them, as a set of that many shards does, can reach the system's limit on mappings and then answers `Memory`.

## Secrets in memory

The scaling kernel processes eight bytes at a time. Shard bytes select neither branches nor table entries in scaling or CRC-32C. Single field multiplication and inversion avoid tables and branches on their operands, except that an inverse tests its operand for zero, which has none; in the fields of `Field::binary` this rests on `black_box` keeping a mask from becoming a jump, which only the compiled code shows and the timing probe checks before a release. The comparison of buffers, of plans and of intact blocks reads every byte of two of one length, and takes two of different lengths for unequal. The crate uses `equal_bytes` for the digest of a shared secret, the SHA-256 of the data when writing and rebuilding a set of shard files, and the fingerprint of the shards a plan was made for. With `protect` this calls secret-protection-core. Without it the crate uses a loop with `black_box`. Both make a best effort to read every byte regardless of where the first difference lies. Whole buffers are not compared by it, as it reads about 0.9 GiB/s on the measuring machine, a fortieth of what their own comparison does. The copies of a block, and a disputed copy against the shard rebuilt for it, are compared with ordinary slice equality, whose time can depend on the bytes and on how far two copies agree, so the time of a vote can tell how much of two copies is the same. `Sources::agrees` and `Code::redundancy` read each stretch of 256 bytes whole and stop after the first that differs. Decoding still branches on error-dependent results, including discrepancies, roots and the number of wrong symbols. Its running time can reveal information about errors.

Owned buffers and the working lists derived from data are wiped on normal drop. What the work leaves on the stack is cleared with `protect` only: without it, copies of what was hashed last, up to a block of SHA-256, 64 bytes, among other temporaries, stay there until other calls overwrite them. With `protect`, storage never written or lent for writing, such as a large buffer refused before its first byte, goes back as the system made it, without being made resident to be wiped; the allocator's memory without `protect` is wiped in any case. A buffer of a page or less may leave its page to the next one instead, wiped whole and still locked: at most 16 such pages wait for the process, on Linux in the kernel's secret memory where it gives it, so that the system may not hibernate after the last buffer is gone either. `protect::lockable_bytes()` gives them back. With `protect` the crate requests guarded pages and reports which OS protections were obtained. Every buffer, and the lists a decoder searches with, the wrong symbols it finds and their places, lie in a `Secret` or a `SecretVec` of secret-protection-core (a decoder's working lists are wiped when let go; the lists of which shards, shares or files differ and the counts per shard lie in the allocator's memory, wiped too unless they are the answer; what a call returns besides data, such as the counts per shard of `Correction::Corrected` and the places of the files a `Vote` names, lies in ordinary vectors the program owns, which are not wiped and hold no byte of a shard): on x86-64 and AArch64 Linux, in a process that had one thread when secret-protection-core first asked for it (at its first secret, isolation or worker), their pages come from the kernel's secret memory (`memfd_secret`), which the kernel itself does not map, up to 4,096 of the process's secrets at a time, buffers and the program's own alike; beyond them, ordinary pages. Each is made under that crate's fork gate: threads making buffers at once take turns, one that waits over 100 ms takes ordinary pages, and a `fork` waits meanwhile. While a program holds such a buffer, a result it keeps included, the system does not hibernate; sleeping is not affected. Where the kernel gives no more of it, beyond the process's limit on locked memory for instance, the pages are ordinary small ones, locked where that limit allows. On the measuring machine, in a process of one thread, encoding two data shards of 512 bytes into two parity shards took about 45 µs with these pages against 32 µs with ordinary ones, 0.64 ms against 0.42 ms on 64 KiB, and the calls of `examples/measure.rs`, on tens of MiB, up to a tenth longer. With `protect` every call that works on data then overwrites 128 KiB of the calling thread's stack below it, where the arithmetic, the checksums and the hash left their temporaries (secret-protection-core's `with_cleared_stack_once`); a call made inside another clears once, at the end of the outer one, which `clear_stack_once` offers a program for many small calls of its own: what they left then stays on the stack until that scope ends; the clearing stops 20 KiB above the end the system names for the thread's stack, a page higher on Apple systems and, on Windows, above the room a thread keeps there for a stack overflow (20 KiB on threads Rust starts) and two pages more, so a thread with less free stack has less of it cleared, and clears nothing on a stack that is not the thread's own, such as a coroutine's, or where looking that end up fails; on Android, on Apple's systems and on Windows with the GNU toolchain, a thread's first clearing does nothing where the system has no key left for the threads' own marks (`pthread_key_create`, `TlsAlloc`) or, on Windows, its heap is full, and a call made inside another then clears for itself; on WebAssembly it clears the main stack, and nothing of a thread whose stack lies in the heap; the calls inside strict work, a strict call's or a program's own, leave it to the strict stack, which secret-protection-core wipes after the work, on Windows down to that margin. `==` on a `Buffer`, a `Changes` or an intact `Block`, and so on a `Plan` or a `Rebuilt`, clears it too, also when the caller compares what a strict call returned. It is best effort: the window is fixed, not measured against how deep the work went; a panic clears it only as it unwinds, so a build that aborts on panic ends with nothing cleared; the registers a call may change are zeroed before and after the clearing on x86-64, 32-bit x86 and AArch64, but AArch64's x18, APX's r16 to r31 and AMX's tiles; those a callee keeps, heap copies, the caller's own frames and what a call returns stay as they are. It is neither the strict mode's protected stack nor an isolation of the process. Measured on 0.3.0, the clearing costs about 7 µs for each outermost call on the main thread of the measuring machine and about 5 µs on another thread, as it writes its frames twice and, on Linux's main thread, looks up the stack's end first: about a sixth of a call that encodes two data shards of 512 bytes into two parity shards in a process of one thread (45 µs), a tenth at 4 KiB (68 µs) and a hundredth at 64 KiB (0.64 ms). The system may give less than it is asked for: pages beyond its lock limit stay unlocked, and the protection crate's own constructors that this crate uses (`Secret::try_zeroed`, `SecretVec::try_with_capacity`) succeed all the same, while `Secret::locked` and `SecretVec::locked` refuse. `Buffer::is_locked`, `Buffer::is_out_of_dumps` and `Buffer::is_out_of_children` say what a buffer got, and `Changes::is_locked` what a list got. Windows keeps at most 512 blocks of a process out of its error reports, so a buffer beyond them stays in, and says so. Crash dumps and other programs that read the memory of the process are shut out for the whole process only by `protect::Isolation::enter`, or, as far as a program with a window can have it, by `protect::Isolation::enter_for_window`; both report what each system confirmed: that is the program's call, as a library does not isolate its host's process by itself. The protection crate does change some limits and handlers of the process for its buffers. On Unix systems it raises the soft limit on locked memory (`RLIMIT_MEMLOCK`) to the hard one before the first lock, which programs started later inherit, and it registers `fork` handlers: by one a child knows that its parent's buffers are not its own, by those of the fork gate on Linux a `fork` waits. On Windows it raises the working set's minimum and maximum by the pages it locks, for as long as it holds them. With `alloc` alone it uses allocator memory. Ordinary caller-provided input, mappings and output buffers remain the caller’s responsibility. Indexes, counts and public metadata may live outside protected pages.

### The strict mode

Strict data calls check the protection of supplied storage before processing it. A secret-bearing operation runs as strict work of secret-protection-core on a dedicated 512 KiB stack that the crate wipes after the work: whole on Unix, where the stack is pages of its own; on Windows, which makes every stack itself, the committed stack is locked and kept out of Windows Error Reporting before the work and overwritten after it down to the margin a clearing leaves there. That crate refuses each new buffer it makes meanwhile on the thread, this crate's own and those it makes for itself, before any secret is written into it, unless the buffer has every required protection. Required pages are locked and excluded from child processes. Linux and Android also require per-mapping dump exclusion, and Windows exclusion from Windows Error Reporting, which leaves other dump mechanisms outside it. On Apple systems a program that needs secrets out of dumps confirms `protect::Isolation`'s report before it hands them over. A strict call inside a program's own strict work that requires as much runs on that work's stack. When it is refused a buffer it makes, the program's work is refused too, whatever that work makes of the answer; storage the program hands to the call is refused by the call's own `Result` alone, and the work goes on. A shortage of locked memory can cause a refusal even when ordinary RAM is plentiful. A full heap is answered with `Memory`: secret-protection-core starts the thread of the work itself and keeps the marks of a thread without the heap, so this crate has no thread-local value of its own. The exception is a library that a program for Linux loads while it runs, where glibc takes a thread's variables from the heap and ends the program if there is none. `tests/full_heap.rs` refuses in turn each allocation that Rust code makes in every strict call, not those of the system's own libraries; it runs on Linux, macOS and Windows.

WebAssembly lacks the protected stack required by these calls. Constructors using only public parameters can still succeed. No thread of the process may fork during a strict call. A child must reopen files rather than reuse the parent’s protected views. The guarantee ends at the caller’s storage, callbacks, disk writes, hibernation and the host. [Strict Rust interface](API.md#handle-protected-data).

## Measured time

`cargo run --release --example measure` measures the calls on the machine it runs on, each case in a process of its own. On an Intel Core i7-1260P under Linux 7.0, in one thread, on 2026-11-30, with the buffers in secret pages as 0.3.0 makes them:

| Call               | Shape                                                             |   Data | Reading the files | The call | MiB/s | ns per step | Held before | Added by the call |
| ------------------ | ----------------------------------------------------------------- | -----: | ----------------: | -------: | ----: | ----------: | ----------: | ----------------: |
| `Code::encode`     | GF(2^8), k = 10, 4 shards made                                    | 80 MiB |                   |   0.36 s |   224 |             |      82 MiB |            32 MiB |
| `Code::encode`     | GF(2^16), k = 100, 20 shards made                                 | 25 MiB |                   |   1.12 s |    22 |             |      27 MiB |             6 MiB |
| `Code::correct`    | GF(2^8), k = 10 + 4, two wrong symbols at one offset in a hundred | 80 MiB |                   |   1.34 s |    60 |             |     114 MiB |             4 MiB |
| `Code::correct`    | GF(2^16), k = 100 + 20, the same                                  | 25 MiB |                   |   2.71 s |     9 |             |      33 MiB |             4 MiB |
| `FileSet::rebuild` | GF(2^8), k = 10 + 4, 4 data files lost                            | 64 MiB |            0.35 s |   0.31 s |   206 |         1.2 |      92 MiB |            64 MiB |
| `FileSet::rebuild` | GF(2^16), k = 200 + 50, 50 data files lost                        | 32 MiB |            0.14 s |   3.62 s |     9 |         4.3 |      43 MiB |            31 MiB |
| `FileSet::repairs` | GF(2^8), the 4 lost files                                         | 64 MiB |            0.29 s |   0.42 s |   154 |         1.6 |      92 MiB |            25 MiB |
| `FileSet::repairs` | GF(2^16), the 50 lost files                                       | 32 MiB |            0.18 s |   3.60 s |     9 |         4.3 |      43 MiB |             8 MiB |

Reading the files is `Pile::new`, which checks every block's checksum. The sets state no digest, so the time of a call is that of the work its steps count. "Held before" is the resident memory of the process with its inputs, "added" what the call added at its peak: the shards or files it made, its data, and for a correction its syndromes, at most 4 MiB.

On 2026-11-15, before 0.3.0, the same encoding and rebuilds built for WebAssembly and run once in Node 26, whose engine is Chrome's, with the input made beforehand and the result let go afterwards, took 0.13 seconds to encode 20 MiB in GF(2^8) (156 MiB/s), 0.09 seconds to rebuild 16 MiB in GF(2^8) at 1.4 nanoseconds a step, and 1.03 seconds to rebuild 8 MiB in GF(2^16) at 4.9 nanoseconds a step. The harness for that timing run is not in the repository; its Node.js script, `wasm/run.mjs`, runs the WebAssembly checks only.

## Self-test and tests

The built-in self-test runs 17 checks with an allocator and 11 without one. Its independent fixtures include QR parity, CRC-32C, SHA-256 and reference interpolation. Two checks test internal properties: a changed shard is told from the right one, and files that state the digest of other data are refused. Agreement between the allocating, caller-buffer and strict interfaces tests consistency across paths.

The integration suite checks the published MHFE repair words and compares GF(256) and composite GF(65,536) shards with reed-solomon-erasure 6.0.0. Small evaluation codes are rebuilt from every k-subset in all three named fields. The nearest-word decoder oracle uses GF(256). For GF(2,048) the long-division test samples products, while a separate exhaustive test checks the field laws and the scaling kernel. Fixed file vectors cover header bytes, trailer precedence, truncation and block checksums. See the [test suite](../tests/suite), [field tests](../src/field) and [coverage report](COVERAGE.md).

## References

- ISO/IEC 18004:2015, QR code bar code symbology specification, annex I: the worked example of a version 1-M symbol.
- MHFE-REPAIR-1, the optional profile of repair words of the MHFE specification: its generators and published vectors.
- I. S. Reed, G. Solomon, "Polynomial codes over certain finite fields", Journal of the Society for Industrial and Applied Mathematics 8(2), 1960.
- E. R. Berlekamp, Algebraic Coding Theory, McGraw-Hill, 1968.
- J. L. Massey, "Shift-register synthesis and BCH decoding", IEEE Transactions on Information Theory 15(1), 1969.
- G. Castagnoli, S. Bräuer, M. Herrmann, "Optimization of cyclic redundancy-check codes with 24 and 32 parity bits", IEEE Transactions on Communications 41(6), 1993: the polynomial of CRC-32C. RFC 3720, section 12.1 and appendix B.4, has its conventions as used here.
- M. O. Rabin, "Efficient dispersal of information for security, load balancing, and fault tolerance", Journal of the ACM 36(2), 1989.
- J. S. Plank, "A tutorial on Reed–Solomon coding for fault-tolerance in RAID-like systems", Software: Practice and Experience 27(9), 1997; J. S. Plank, Y. Ding, "Note: correction to the 1997 tutorial on Reed–Solomon coding", Software: Practice and Experience 35(2), 2005.
- [Backblaze JavaReedSolomon](https://github.com/Backblaze/JavaReedSolomon), [klauspost/reedsolomon](https://github.com/klauspost/reedsolomon), [reed-solomon-erasure](https://crates.io/crates/reed-solomon-erasure): implementations of the same code over GF(2^8).
