//! Merkle DAG of one publication: `I2DG` root, `I2IX` index and `RAW` leaf blocks.
//!
//! [`build_dag`] streams plaintext into encrypted blocks; [`read_dag`] verifies and
//! decrypts them back. Both work through callbacks, so storage and network stay outside.

use std::io::{self, Read, Write};

use rand_core::{OsRng, RngCore};
use x25519_dalek::PublicKey;

use crate::aci::{Aci, Codec, ReadCap};
use crate::consts::{
    ACI_BYTES, AEAD_TAG_BYTES, CHUNK_SIZE, INDEX_HEADER_BYTES, MAX_BLOCK_SIZE, MAX_DEPTH,
    MAX_LINKS, MAX_RECIPIENTS, OBJECT_VERSION, RECIPIENT_ENTRY_BYTES, ROOT_HEADER_BYTES, SUITE_V1,
};
use crate::crypto::{RecipientEntry, dummy_entry, open_chunk, seal_chunk_in_place, wrap_readcap};

/// Root flag: chunk 0 is stored inside the root body.
pub const FLAG_INLINE: u8 = 0x01;
const ROOT_MAGIC: &[u8; 4] = b"I2DG";
const INDEX_MAGIC: &[u8; 4] = b"I2IX";
/// Most chunks a depth-2 tree can address (768³).
pub const MAX_CHUNKS: usize = MAX_LINKS * MAX_LINKS * MAX_LINKS;
#[expect(clippy::cast_possible_truncation, reason = "32768 fits in u32")]
const CHUNK_SIZE_U32: u32 = CHUNK_SIZE as u32;

/// Failure while building, parsing or reading a DAG.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DagError {
    /// Block exceeds [`MAX_BLOCK_SIZE`].
    #[error("block exceeds the maximum size")]
    TooLarge,
    /// Block bytes do not hash to the requested ACI (bad provider, retry elsewhere).
    #[error("block does not match its ACI")]
    AciMismatch,
    /// Block structure violates the spec.
    #[error("malformed block")]
    Malformed,
    /// No recipient entry opens with the given key.
    #[error("not a recipient of this content")]
    NotARecipient,
    /// A hash-valid chunk failed authentication: the root is malicious (fatal).
    #[error("chunk failed authentication")]
    DecryptionFailed,
    /// A recipient public key has small order.
    #[error("invalid recipient key")]
    InvalidRecipient,
    /// More than [`MAX_RECIPIENTS`] recipients.
    #[error("too many recipients")]
    TooManyRecipients,
    /// Content needs more than [`MAX_CHUNKS`] chunks.
    #[error("content too large")]
    ContentTooLarge,
    /// Reading input, writing output, or the block sink/source failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Serializes an `I2DG` root block.
#[must_use]
pub fn encode_root(
    flags: u8,
    depth: u8,
    total_size: u64,
    chunk_count: u32,
    recipients: &[RecipientEntry],
    body: &[u8],
) -> Vec<u8> {
    let recip_count = u16::try_from(recipients.len()).expect("caller caps recipients at 64");
    let body_len = u32::try_from(body.len()).expect("root body is at most one chunk or 768 links");
    let mut b = Vec::with_capacity(
        ROOT_HEADER_BYTES + recipients.len() * RECIPIENT_ENTRY_BYTES + body.len(),
    );
    b.extend_from_slice(ROOT_MAGIC);
    b.extend_from_slice(&[OBJECT_VERSION, SUITE_V1, flags, depth]);
    b.extend_from_slice(&total_size.to_le_bytes());
    b.extend_from_slice(&chunk_count.to_le_bytes());
    b.extend_from_slice(&CHUNK_SIZE_U32.to_le_bytes());
    b.extend_from_slice(&recip_count.to_le_bytes());
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(&body_len.to_le_bytes());
    recipients.iter().for_each(|r| b.extend_from_slice(r));
    b.extend_from_slice(body);
    b
}

/// Validated view of a root block.
#[derive(Clone, Copy)]
pub struct RootView<'a> {
    /// Flag bits ([`FLAG_INLINE`]).
    pub flags: u8,
    /// Index levels below the root.
    pub depth: u8,
    /// Plaintext length.
    pub total_size: u64,
    /// Number of chunks.
    pub chunk_count: u32,
    recipients: &'a [u8],
    /// Inline ciphertext or concatenated child ACIs.
    pub body: &'a [u8],
}

impl<'a> RootView<'a> {
    /// True when chunk 0 is the root body.
    #[must_use]
    pub const fn is_inline(&self) -> bool {
        self.flags & FLAG_INLINE != 0
    }

    /// Recipient entries, including dummies.
    pub fn recipient_entries(&self) -> impl Iterator<Item = &'a RecipientEntry> + use<'a> {
        self.recipients
            .as_chunks::<RECIPIENT_ENTRY_BYTES>()
            .0
            .iter()
    }

    /// Child ACIs of a non-inline root, checked to carry the codec their level needs.
    ///
    /// # Errors
    /// [`DagError::Malformed`] for inline roots, unparsable ACIs or wrong child codecs.
    pub fn links(&self) -> Result<Vec<Aci>, DagError> {
        if self.is_inline() {
            return Err(DagError::Malformed);
        }
        let codec = if self.depth == 0 {
            Codec::Raw
        } else {
            Codec::Index
        };
        parse_links(self.body, codec)
    }
}

fn parse_links(b: &[u8], codec: Codec) -> Result<Vec<Aci>, DagError> {
    b.as_chunks::<ACI_BYTES>()
        .0
        .iter()
        .map(|c| match Aci::from_bytes(c) {
            Ok(aci) if aci.codec() == codec => Ok(aci),
            _ => Err(DagError::Malformed),
        })
        .collect()
}

fn le_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().expect("2-byte field"))
}

fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4-byte field"))
}

/// Chunk count implied by a plaintext length: `max(1, ceil(total / 32768))`.
#[must_use]
pub const fn chunk_count_for(total_size: u64) -> u64 {
    let n = total_size.div_ceil(CHUNK_SIZE as u64);
    if n == 0 { 1 } else { n }
}

/// Parses and validates an `I2DG` root block.
///
/// # Errors
/// [`DagError::TooLarge`] or [`DagError::Malformed`].
pub fn parse_root(b: &[u8]) -> Result<RootView<'_>, DagError> {
    if b.len() > MAX_BLOCK_SIZE {
        return Err(DagError::TooLarge);
    }
    if b.len() < ROOT_HEADER_BYTES
        || &b[..4] != ROOT_MAGIC
        || b[4] != OBJECT_VERSION
        || b[5] != SUITE_V1
    {
        return Err(DagError::Malformed);
    }
    let (flags, depth) = (b[6], b[7]);
    let total_size = u64::from_le_bytes(b[8..16].try_into().expect("8-byte field"));
    let chunk_count = le_u32(b, 16);
    let recip_count = usize::from(le_u16(b, 24));
    let body_len = le_u32(b, 28) as usize;
    let recip_len = recip_count * RECIPIENT_ENTRY_BYTES;
    if flags & !FLAG_INLINE != 0
        || b[26..28] != [0, 0]
        || le_u32(b, 20) as usize != CHUNK_SIZE
        || recip_count > MAX_RECIPIENTS
        || depth > MAX_DEPTH
        || u64::from(chunk_count) != chunk_count_for(total_size)
        || b.len() != ROOT_HEADER_BYTES + recip_len + body_len
    {
        return Err(DagError::Malformed);
    }
    let inline = flags & FLAG_INLINE != 0;
    if inline
        && (chunk_count != 1 || depth != 0 || body_len as u64 != total_size + AEAD_TAG_BYTES as u64)
    {
        return Err(DagError::Malformed);
    }
    if !inline
        && (body_len == 0
            || !body_len.is_multiple_of(ACI_BYTES)
            || body_len / ACI_BYTES > MAX_LINKS)
    {
        return Err(DagError::Malformed);
    }
    let recipients_end = ROOT_HEADER_BYTES + recip_len;
    Ok(RootView {
        flags,
        depth,
        total_size,
        chunk_count,
        recipients: &b[ROOT_HEADER_BYTES..recipients_end],
        body: &b[recipients_end..],
    })
}

/// Serializes an `I2IX` index block of the given level (1 = children are leaves).
#[must_use]
pub fn encode_index(level: u8, links: &[Aci]) -> Vec<u8> {
    let count = u16::try_from(links.len()).expect("at most 768 links");
    let mut b = Vec::with_capacity(INDEX_HEADER_BYTES + links.len() * ACI_BYTES);
    b.extend_from_slice(INDEX_MAGIC);
    b.extend_from_slice(&[OBJECT_VERSION, level]);
    b.extend_from_slice(&count.to_le_bytes());
    links.iter().for_each(|l| b.extend_from_slice(l.as_bytes()));
    b
}

/// A parsed index block.
#[derive(Debug, PartialEq, Eq)]
pub struct IndexBlock {
    /// Height above the leaves (1 or 2).
    pub level: u8,
    /// Child ACIs in chunk order, codec-checked for the level.
    pub links: Vec<Aci>,
}

/// Parses and validates an `I2IX` index block.
///
/// # Errors
/// [`DagError::TooLarge`] or [`DagError::Malformed`].
pub fn parse_index(b: &[u8]) -> Result<IndexBlock, DagError> {
    if b.len() > MAX_BLOCK_SIZE {
        return Err(DagError::TooLarge);
    }
    if b.len() < INDEX_HEADER_BYTES || &b[..4] != INDEX_MAGIC || b[4] != OBJECT_VERSION {
        return Err(DagError::Malformed);
    }
    let level = b[5];
    let count = usize::from(le_u16(b, 6));
    if !(1..=MAX_DEPTH).contains(&level)
        || !(1..=MAX_LINKS).contains(&count)
        || b.len() != INDEX_HEADER_BYTES + count * ACI_BYTES
    {
        return Err(DagError::Malformed);
    }
    let codec = if level == 1 { Codec::Raw } else { Codec::Index };
    Ok(IndexBlock {
        level,
        links: parse_links(&b[INDEX_HEADER_BYTES..], codec)?,
    })
}

/// Checks size and hash of a received block before anything else touches it.
///
/// # Errors
/// [`DagError::TooLarge`] or [`DagError::AciMismatch`].
pub fn verify_block(aci: &Aci, block: &[u8]) -> Result<(), DagError> {
    if block.len() > MAX_BLOCK_SIZE {
        return Err(DagError::TooLarge);
    }
    if !aci.verify(block) {
        return Err(DagError::AciMismatch);
    }
    Ok(())
}

/// Plaintext length of chunk `index` in content of `total_size` bytes.
#[must_use]
pub fn chunk_len(total_size: u64, index: u32) -> usize {
    let start = u64::from(index) * CHUNK_SIZE as u64;
    usize::try_from(total_size.saturating_sub(start).min(CHUNK_SIZE as u64)).expect("≤ CHUNK_SIZE")
}

/// Wraps `cap` to every recipient, pads to the next of {1, 2, 4, …, 64} with dummies, and shuffles.
///
/// # Errors
/// [`DagError::TooManyRecipients`] or [`DagError::InvalidRecipient`].
pub fn recipient_entries(
    cap: &ReadCap,
    recipients: &[PublicKey],
) -> Result<Vec<RecipientEntry>, DagError> {
    if recipients.len() > MAX_RECIPIENTS {
        return Err(DagError::TooManyRecipients);
    }
    if recipients.is_empty() {
        return Ok(Vec::new());
    }
    let padded = recipients.len().next_power_of_two();
    let mut entries = Vec::with_capacity(padded);
    for r in recipients {
        entries.push(wrap_readcap(cap, r).ok_or(DagError::InvalidRecipient)?);
    }
    entries.resize_with(padded, dummy_entry);
    // Fisher–Yates; the modulo bias of a u64 over ≤ 64 slots is negligible.
    for i in (1..entries.len()).rev() {
        let j = usize::try_from(OsRng.next_u64() % (i as u64 + 1)).expect("j ≤ i");
        entries.swap(i, j);
    }
    Ok(entries)
}

fn read_chunk(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(CHUNK_SIZE + AEAD_TAG_BYTES);
    reader.take(CHUNK_SIZE as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Encrypts `reader` into a DAG, handing every block to `sink` (leaves first, root last).
///
/// Memory use is one chunk plus 36 bytes per chunk. Returns the root ACI.
///
/// # Errors
/// I/O errors from `reader`/`sink`, [`DagError::ContentTooLarge`], or recipient errors.
pub fn build_dag(
    mut reader: impl Read,
    cap: &ReadCap,
    recipients: &[RecipientEntry],
    mut sink: impl FnMut(Aci, Vec<u8>) -> io::Result<()>,
) -> Result<Aci, DagError> {
    if recipients.len() > MAX_RECIPIENTS {
        return Err(DagError::TooManyRecipients);
    }
    let mut cur = read_chunk(&mut reader)?;
    let mut next = read_chunk(&mut reader)?;

    if next.is_empty() {
        let total_size = cur.len() as u64;
        seal_chunk_in_place(cap, 0, &mut cur);
        let root = encode_root(FLAG_INLINE, 0, total_size, 1, recipients, &cur);
        let root_aci = Aci::for_block(Codec::Root, &root);
        sink(root_aci, root)?;
        return Ok(root_aci);
    }

    let mut level: Vec<Aci> = Vec::new();
    let mut total_size = 0u64;
    loop {
        if level.len() == MAX_CHUNKS {
            return Err(DagError::ContentTooLarge);
        }
        total_size += cur.len() as u64;
        let index = u32::try_from(level.len()).expect("MAX_CHUNKS fits in u32");
        seal_chunk_in_place(cap, index, &mut cur);
        let aci = Aci::for_block(Codec::Raw, &cur);
        sink(aci, cur)?;
        level.push(aci);
        if next.is_empty() {
            break;
        }
        cur = next;
        next = read_chunk(&mut reader)?;
    }
    let chunk_count = u32::try_from(level.len()).expect("MAX_CHUNKS fits in u32");

    let mut depth = 0u8;
    while level.len() > MAX_LINKS {
        depth += 1;
        let mut parents = Vec::with_capacity(level.len().div_ceil(MAX_LINKS));
        for links in level.chunks(MAX_LINKS) {
            let ix = encode_index(depth, links);
            let aci = Aci::for_block(Codec::Index, &ix);
            sink(aci, ix)?;
            parents.push(aci);
        }
        level = parents;
    }

    let body: Vec<u8> = level.iter().flat_map(|a| *a.as_bytes()).collect();
    let root = encode_root(0, depth, total_size, chunk_count, recipients, &body);
    let root_aci = Aci::for_block(Codec::Root, &root);
    sink(root_aci, root)?;
    Ok(root_aci)
}

fn fetch_verified(
    fetch: &mut impl FnMut(&Aci) -> io::Result<Vec<u8>>,
    aci: &Aci,
) -> Result<Vec<u8>, DagError> {
    let block = fetch(aci)?;
    verify_block(aci, &block)?;
    Ok(block)
}

/// Number of blocks at each height of a left-full tree: `[chunks, level-1, …, root links]`.
fn level_sizes(chunk_count: u32, depth: u8) -> Vec<usize> {
    let mut sizes = vec![chunk_count as usize];
    for _ in 0..depth {
        let below = *sizes.last().expect("non-empty");
        sizes.push(below.div_ceil(MAX_LINKS));
    }
    sizes
}

/// Walks the index levels of a non-inline root and returns all leaf ACIs in chunk order.
///
/// Checks codecs, levels, the left-full shape and that exactly `chunk_count` leaves exist.
///
/// # Errors
/// [`DagError::Malformed`], [`DagError::AciMismatch`], [`DagError::TooLarge`] or fetch I/O errors.
pub fn leaf_acis(
    root: &RootView<'_>,
    mut fetch: impl FnMut(&Aci) -> io::Result<Vec<u8>>,
) -> Result<Vec<Aci>, DagError> {
    let sizes = level_sizes(root.chunk_count, root.depth);
    let mut level = root.links()?;
    if level.len() != sizes[usize::from(root.depth)] {
        return Err(DagError::Malformed);
    }
    for height in (1..=root.depth).rev() {
        let below = sizes[usize::from(height) - 1];
        let mut children = Vec::with_capacity(below);
        for (j, aci) in level.iter().enumerate() {
            let ix = parse_index(&fetch_verified(&mut fetch, aci)?)?;
            let expected = (below - j * MAX_LINKS).min(MAX_LINKS);
            if ix.level != height || ix.links.len() != expected {
                return Err(DagError::Malformed);
            }
            children.extend(ix.links);
        }
        level = children;
    }
    Ok(level)
}

/// Opens the ReadCap of a root block with a recipient secret key.
///
/// # Errors
/// [`DagError::NotARecipient`] when no entry opens.
pub fn root_readcap(
    root: &RootView<'_>,
    sk: &x25519_dalek::StaticSecret,
) -> Result<ReadCap, DagError> {
    crate::crypto::find_readcap(root.recipient_entries(), sk).ok_or(DagError::NotARecipient)
}

/// Fetches, verifies and decrypts a whole publication into `out`. Returns the plaintext length.
///
/// # Errors
/// Any [`DagError`]; `AciMismatch` means a bad source, `DecryptionFailed`/`Malformed` a bad publication.
pub fn read_dag(
    root_aci: &Aci,
    cap: &ReadCap,
    mut fetch: impl FnMut(&Aci) -> io::Result<Vec<u8>>,
    mut out: impl Write,
) -> Result<u64, DagError> {
    if root_aci.codec() != Codec::Root {
        return Err(DagError::Malformed);
    }
    let root_block = fetch_verified(&mut fetch, root_aci)?;
    let root = parse_root(&root_block)?;
    if root.is_inline() {
        let pt = open_chunk(cap, 0, root.body).ok_or(DagError::DecryptionFailed)?;
        out.write_all(&pt)?;
        return Ok(root.total_size);
    }
    let leaves = leaf_acis(&root, &mut fetch)?;
    for (index, aci) in (0u32..).zip(&leaves) {
        let leaf = fetch_verified(&mut fetch, aci)?;
        if leaf.len() != chunk_len(root.total_size, index) + AEAD_TAG_BYTES {
            return Err(DagError::Malformed);
        }
        out.write_all(&open_chunk(cap, index, &leaf).ok_or(DagError::DecryptionFailed)?)?;
    }
    Ok(root.total_size)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use proptest::prelude::*;
    use x25519_dalek::StaticSecret;

    use super::*;

    type Blocks = HashMap<Aci, Vec<u8>>;

    fn cap() -> ReadCap {
        ReadCap::from_key([0x42; 32])
    }

    fn data(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i * 31 % 251).expect("< 251"))
            .collect()
    }

    fn build(pt: &[u8], recipients: &[RecipientEntry]) -> (Aci, Blocks) {
        let mut blocks = Blocks::new();
        let root = build_dag(pt, &cap(), recipients, |aci, b| {
            assert!(b.len() <= MAX_BLOCK_SIZE);
            blocks.insert(aci, b);
            Ok(())
        })
        .expect("build succeeds");
        (root, blocks)
    }

    fn fetcher(blocks: &Blocks) -> impl FnMut(&Aci) -> io::Result<Vec<u8>> + '_ {
        |aci| {
            blocks
                .get(aci)
                .cloned()
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        }
    }

    fn read(root: &Aci, blocks: &Blocks, cap: &ReadCap) -> Result<Vec<u8>, DagError> {
        let mut out = Vec::new();
        let n = read_dag(root, cap, fetcher(blocks), &mut out)?;
        assert_eq!(n, out.len() as u64);
        Ok(out)
    }

    #[test]
    fn spec_sizes_build_expected_shapes_and_round_trip() {
        // (size, blocks, inline, depth)
        for (len, n_blocks, inline, depth) in [
            (0, 1, true, 0),
            (1, 1, true, 0),
            (CHUNK_SIZE, 1, true, 0),
            (CHUNK_SIZE + 1, 3, false, 0),
            (MAX_LINKS * CHUNK_SIZE, MAX_LINKS + 1, false, 0),
            (MAX_LINKS * CHUNK_SIZE + 1, MAX_LINKS + 1 + 2 + 1, false, 1),
        ] {
            let pt = data(len);
            let (root, blocks) = build(&pt, &[]);
            assert_eq!(blocks.len(), n_blocks, "size {len}");
            let view = parse_root(&blocks[&root]).expect("valid root");
            assert_eq!(
                (view.is_inline(), view.depth),
                (inline, depth),
                "size {len}"
            );
            assert_eq!(view.chunk_count as usize, len.div_ceil(CHUNK_SIZE).max(1));
            assert_eq!(
                read(&root, &blocks, &cap()).expect("reads back"),
                pt,
                "size {len}"
            );
        }
    }

    #[test]
    fn build_is_deterministic_for_a_fixed_readcap() {
        assert_eq!(build(&data(70_000), &[]).0, build(&data(70_000), &[]).0);
    }

    #[test]
    fn root_sizes_match_spec_examples() {
        let sk = StaticSecret::random_from_rng(OsRng);
        let entries = recipient_entries(&cap(), &[PublicKey::from(&sk)]).expect("valid");
        let (root, blocks) = build(&data(4096), &entries);
        assert_eq!(blocks[&root].len(), 4_228);
        let (root, blocks) = build(&data(1 << 20), &entries);
        assert_eq!(blocks[&root].len(), 1_268);
    }

    #[test]
    fn recipients_are_padded_and_can_open() {
        let keys: Vec<_> = (0..3)
            .map(|_| StaticSecret::random_from_rng(OsRng))
            .collect();
        let pubs: Vec<_> = keys.iter().map(PublicKey::from).collect();
        let entries = recipient_entries(&cap(), &pubs).expect("valid");
        assert_eq!(entries.len(), 4);
        let (root, blocks) = build(&data(100), &entries);
        let view = parse_root(&blocks[&root]).expect("valid");
        for sk in &keys {
            let got = root_readcap(&view, sk).expect("recipient");
            assert_eq!(read(&root, &blocks, &got).expect("reads"), data(100));
        }
        let stranger = StaticSecret::random_from_rng(OsRng);
        assert!(matches!(
            root_readcap(&view, &stranger),
            Err(DagError::NotARecipient)
        ));
    }

    #[test]
    fn recipient_limits() {
        let pk = PublicKey::from(&StaticSecret::random_from_rng(OsRng));
        assert_eq!(
            recipient_entries(&cap(), &vec![pk; 64])
                .expect("64 ok")
                .len(),
            64
        );
        assert!(matches!(
            recipient_entries(&cap(), &vec![pk; 65]),
            Err(DagError::TooManyRecipients)
        ));
        assert!(matches!(
            recipient_entries(&cap(), &[PublicKey::from([0; 32])]),
            Err(DagError::InvalidRecipient)
        ));
    }

    #[test]
    fn tampered_block_is_rejected_before_decryption() {
        let (root, mut blocks) = build(&data(CHUNK_SIZE * 2), &[]);
        let leaf = *blocks
            .keys()
            .find(|a| a.codec() == Codec::Raw)
            .expect("has leaves");
        blocks.get_mut(&leaf).expect("present")[0] ^= 1;
        assert!(matches!(
            read(&root, &blocks, &cap()),
            Err(DagError::AciMismatch)
        ));
    }

    #[test]
    fn wrong_readcap_is_a_fatal_decryption_failure() {
        let (root, blocks) = build(&data(CHUNK_SIZE * 2), &[]);
        let other = ReadCap::from_key([0x43; 32]);
        assert!(matches!(
            read(&root, &blocks, &other),
            Err(DagError::DecryptionFailed)
        ));
        let (root, blocks) = build(&data(10), &[]);
        assert!(matches!(
            read(&root, &blocks, &other),
            Err(DagError::DecryptionFailed)
        ));
    }

    #[test]
    fn missing_block_surfaces_io_error() {
        let (root, mut blocks) = build(&data(CHUNK_SIZE * 2), &[]);
        blocks.retain(|a, _| a.codec() == Codec::Root);
        assert!(
            matches!(read(&root, &blocks, &cap()), Err(DagError::Io(e)) if e.kind() == io::ErrorKind::NotFound)
        );
    }

    fn valid_root() -> Vec<u8> {
        encode_root(
            0,
            0,
            40_000,
            2,
            &[],
            &[
                *Aci::for_block(Codec::Raw, b"a").as_bytes(),
                *Aci::for_block(Codec::Raw, b"b").as_bytes(),
            ]
            .concat(),
        )
    }

    #[test]
    fn parse_root_rejects_every_malformation() {
        let good = valid_root();
        assert!(parse_root(&good).is_ok());
        let mutations: [(usize, u8); 9] = [
            (0, b'X'),  // magic
            (4, 2),     // version
            (5, 2),     // suite
            (6, 0x02),  // reserved flag
            (7, 3),     // depth
            (16, 3),    // chunk_count
            (21, 0x40), // chunk_size
            (26, 1),    // reserved
            (24, 1),    // recip_count without entries
        ];
        for (at, v) in mutations {
            let mut b = good.clone();
            b[at] = v;
            assert!(
                matches!(parse_root(&b), Err(DagError::Malformed)),
                "offset {at}"
            );
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(matches!(parse_root(&trailing), Err(DagError::Malformed)));
        assert!(matches!(parse_root(&good[..31]), Err(DagError::Malformed)));
        assert!(matches!(
            parse_root(&vec![0; MAX_BLOCK_SIZE + 1]),
            Err(DagError::TooLarge)
        ));
        // Body not a multiple of 36.
        assert!(matches!(
            parse_root(&encode_root(0, 0, 1, 1, &[], &[0; 35])),
            Err(DagError::Malformed)
        ));
        // Empty body.
        assert!(matches!(
            parse_root(&encode_root(0, 0, 1, 1, &[], &[])),
            Err(DagError::Malformed)
        ));
        // Inline with wrong body length / chunk count / depth.
        assert!(matches!(
            parse_root(&encode_root(FLAG_INLINE, 0, 5, 1, &[], &[0; 20])),
            Err(DagError::Malformed)
        ));
        assert!(matches!(
            parse_root(&encode_root(FLAG_INLINE, 1, 5, 1, &[], &[0; 21])),
            Err(DagError::Malformed)
        ));
        assert!(parse_root(&encode_root(FLAG_INLINE, 0, 5, 1, &[], &[0; 21])).is_ok());
    }

    #[test]
    fn links_enforce_child_codec() {
        let index_child = encode_root(
            0,
            0,
            1,
            1,
            &[],
            Aci::for_block(Codec::Index, b"x").as_bytes(),
        );
        let view = parse_root(&index_child).expect("structurally valid");
        assert!(matches!(view.links(), Err(DagError::Malformed)));
    }

    #[test]
    fn parse_index_rejects_every_malformation() {
        let leaf = Aci::for_block(Codec::Raw, b"leaf");
        let good = encode_index(1, &[leaf, leaf]);
        assert_eq!(parse_index(&good).expect("valid").links, vec![leaf, leaf]);
        for (at, v) in [
            (0usize, b'X'),
            (4, 2),
            (5, 0),
            (5, 3),
            (5, 2),
            (6, 3),
            (6, 0),
        ] {
            let mut b = good.clone();
            b[at] = v;
            assert!(
                matches!(parse_index(&b), Err(DagError::Malformed)),
                "offset {at}={v}"
            );
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(matches!(parse_index(&trailing), Err(DagError::Malformed)));
        let too_many = vec![leaf; MAX_LINKS + 1];
        assert!(matches!(
            parse_index(&encode_index(1, &too_many)),
            Err(DagError::TooLarge | DagError::Malformed)
        ));
    }

    #[test]
    fn leaf_walk_rejects_non_left_full_index() {
        // 769 chunks: one full index (768) + one with 1 link. Swap the shape to 767 + 2.
        let leaves: Vec<Aci> = (0..769u32)
            .map(|i| Aci::for_block(Codec::Raw, &i.to_le_bytes()))
            .collect();
        let a = encode_index(1, &leaves[..767]);
        let b = encode_index(1, &leaves[767..]);
        let (aa, ba) = (
            Aci::for_block(Codec::Index, &a),
            Aci::for_block(Codec::Index, &b),
        );
        let blocks: Blocks = [(aa, a), (ba, b)].into();
        let body = [*aa.as_bytes(), *ba.as_bytes()].concat();
        let root = encode_root(0, 1, 769 * CHUNK_SIZE as u64, 769, &[], &body);
        let view = parse_root(&root).expect("structurally valid");
        assert!(matches!(
            leaf_acis(&view, fetcher(&blocks)),
            Err(DagError::Malformed)
        ));
    }

    #[test]
    fn chunk_len_covers_last_and_empty_chunks() {
        assert_eq!(chunk_len(0, 0), 0);
        assert_eq!(chunk_len(CHUNK_SIZE as u64 + 5, 0), CHUNK_SIZE);
        assert_eq!(chunk_len(CHUNK_SIZE as u64 + 5, 1), 5);
        assert_eq!(chunk_len(CHUNK_SIZE as u64, 1), 0);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse_root(&bytes);
            let _ = parse_index(&bytes);
        }

        #[test]
        fn round_trip_any_size(len in 0usize..(3 * CHUNK_SIZE + 7)) {
            let pt = data(len);
            let (root, blocks) = build(&pt, &[]);
            prop_assert_eq!(read(&root, &blocks, &cap()).expect("reads"), pt);
        }
    }
}

redacted_debug!(RootView<'_>);
