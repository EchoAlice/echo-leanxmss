//! A study implementation of leanXMSS, Ethereum's hash-based signature scheme.
//!
//! Follows [`formal/Scheme/Spec.lean`] in `ethereum/lean-xmss` at commit `6d8ef7f`,
//! the scheme's normative specification. Not production cryptography.
//!
//! [`formal/Scheme/Spec.lean`]: https://github.com/ethereum/lean-xmss/blob/6d8ef7feb9ad40c656da698b6e5019445dddce94/formal/Scheme/Spec.lean

#![no_std]

mod hash;
mod wots;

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

// TODO:  leanXMSS APIs to implement
pub fn keygen() {
    todo!()
}
pub fn sign() {
    todo!()
}
pub fn verify() {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_length_matches_spec() {
        assert_eq!(SIG_LEN, 2264);
    }
}
