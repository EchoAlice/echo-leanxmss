use crate::N;

use sha3::{
    Keccak256, Shake256,
    digest::{ExtendableOutput, FixedOutput, Update},
};

pub(crate) fn keccak256(data: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak256::default();

    for part in data {
        hasher.update(part);
    }

    hasher.finalize_fixed().into()
}

/// Creates secret material from a seed
pub(crate) fn shake256(data: &[&[u8]], out: &mut [u8]) {
    let mut hasher = Shake256::default();

    for part in data {
        hasher.update(part);
    }

    hasher.finalize_xof_into(out);
}

// Address types: 0, 1, 2, and 5 are FIPS 205's. 9 is leanXMSS's.
pub(crate) const CHAIN: u8 = 0;
pub(crate) const WOTS_PK: u8 = 1;
pub(crate) const TREE: u8 = 2;
pub(crate) const WOTS_PRF: u8 = 5;
pub(crate) const KEYS: u8 = 9;

/// Names the exact spot in the key where a hash happens, so a hash attacked
/// at one spot is useless at any other.  Used as input to `th`.
///
/// `typ` = Describes where the hash is called. Next 3 parameters differ
///         based on the hash site.
/// `keypair` = which one-time key (0 when hashing merkle nodes)
/// `word2` = which row within its structure
/// `word3` = which position within its row
pub(crate) fn address(typ: u8, keypair: u32, word2: u32, word3: u32) -> [u8; 22] {
    let mut address = [0u8; 22];

    // `layer` (byte 0) and `tree` (bytes 1-8) are ported from FIPS 205.
    // Zeroed within leanXMSS, but kept to match the standard.
    address[9] = typ;
    address[10..14].copy_from_slice(&keypair.to_be_bytes());
    address[14..18].copy_from_slice(&word2.to_be_bytes());
    address[18..22].copy_from_slice(&word3.to_be_bytes());

    address
}

/// A tweakable hash limits an attacker's search for a preimage to only pass a
/// *specific* person's signature at a *specific* position within their tree.
/// If extra inputs (`p` and `address`) weren't required, an attacker could
/// search for a preimage across all known signatures simultaneously.
///
/// `p` = leanXMSS user's first half of their public key
/// `address` = states *where* inside the key this hash happens (a chain step,
///             a leaf compression, or a tree node).
/// `x` = underlying data to hash
pub(crate) fn th(p: &[u8; N], address: [u8; 22], x: &[u8]) -> [u8; N] {
    *keccak256(&[p, &address, x]).first_chunk().expect("N <= 32")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak256_empty_input() {
        assert_eq!(
            keccak256(&[]),
            [
                0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
                0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
                0x5d, 0x85, 0xa4, 0x70,
            ]
        )
    }

    #[test]
    fn shake256_empty_input() {
        let mut out = [0u8; 4];
        shake256(&[], &mut out);

        assert_eq!(out, [0x46, 0xb9, 0xdd, 0x2b])
    }

    #[test]
    fn keccak256_split_input() {
        assert_eq!(keccak256(&[b"ab", b"c"]), keccak256(&[b"abc"]))
    }
}
