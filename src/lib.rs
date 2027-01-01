//! A study implementation of leanXMSS, Ethereum's hash-based signature scheme.
//!
//! Follows [`formal/Scheme/Spec.lean`] in `ethereum/lean-xmss` at commit `6d8ef7f`,
//! the scheme's normative specification. Not production cryptography.
//!
//! [`formal/Scheme/Spec.lean`]: https://github.com/ethereum/lean-xmss/blob/6d8ef7feb9ad40c656da698b6e5019445dddce94/formal/Scheme/Spec.lean

#![no_std]

mod hash;
mod tree;
mod wots;

use crate::tree::climb;
use crate::wots::wots_pk_from_sig;

/// Bytes in a hash value, the public parameter `P` and the randomizer `R`.
pub const N: usize = 20;
/// Number of WOTS+ chains.
pub const V: usize = 80;
/// Positions per chain (so each digit is 2 bits).
pub const W: usize = 4;
/// The sum every codeword's digits must hit (the target-sum encoding).
pub const T: usize = 160;
/// Tree height: a key has 2^H one-time keys.
pub const H: usize = 32;
/// Bytes in a message.
pub const MSG_LEN: usize = 40;
/// Bytes in a signature: leaf index, randomizer, chain values, authentication path.
pub const SIG_LEN: usize = 4 + N + V * N + H * N;
/// FIPS 205's message framing: `0x00 ‖ len(CONTEXT) ‖ CONTEXT`.
pub(crate) const FRAME: [u8; 20] = *b"\x00\x12leanXMSS:h32w4T160";

pub struct PublicKey {
    p: [u8; N],
    root: [u8; N],
}

impl PublicKey {
    pub fn from_bytes(_bytes: [u8; 40]) {
        todo!()
    }
}

// TODO: S, P, prf, root, upper tree
// Cache upper tree within SecretKey so the entire tree doesn't have to be
// recomputed every time a user signs a message.
pub struct SecretKey;

pub struct Signature {
    e: u32,
    r: [u8; N],
    values: [[u8; N]; V],
    path: [[u8; N]; H],
}

impl Signature {
    pub fn from_bytes(_bytes: [u8; SIG_LEN]) {
        todo!()
    }
}

// Called once by each validator within the consensus layer.
// Note: This call can takes days to run.
pub fn keygen(_secret_seed: [u8; 32]) -> (PublicKey, SecretKey) {
    // 1. leaves = wots_pk() * 2^32

    // 2. root = merkle(leaves)

    todo!()
}

// Called by each validator each time they're attesting to or creating a block.
// Note:
//    - This function must never be called twice with the same `e` (aka leaf).
//      Plan on enforcing this with the type system.
pub fn sign(_sk: SecretKey, _e: u32, _m: [u8; MSG_LEN]) -> [u8; SIG_LEN] {
    // 1. r = randomizer(R0)

    // 2. digits = digits(message, r)  <-- sum of digits must equal 160

    // 3. Walk WOTS+ `e`'s chain secrets up to encoded message's digit values

    // 4. path(secret_key, e)

    todo!()
}

// Called by each validator when verifying an attestation or block proposal.
pub fn verify(pk: &PublicKey, m: &[u8; MSG_LEN], sig: &Signature) -> bool {
    let Some(leaf) = wots_pk_from_sig(&pk.p, &pk.root, sig.e, m, &sig.r, &sig.values) else {
        return false;
    };

    let top = climb(&pk.p, &leaf, sig.e, &sig.path);

    top == pk.root
}

fn randomizer() {
    todo!()
}
