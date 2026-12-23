use crate::N;

use sha3::{Digest, Keccak256};

fn keccak256(data: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak256::new();

    for part in data {
        hasher.update(part);
    }

    hasher.finalize().into()
}

/// For randomness
fn _shake256(_data: &[&[u8]], _out: &mut [u8]) {
    todo!()
}

fn _address() -> [u8; 22] {
    todo!()
}

/// `p` = leanXMSS user's first half of their public key
/// `address` = states *where* inside the key this hash happens
/// `x` = underlying data to hash
fn _th(p: &[u8; 20], address: &[u8; 22], x: &[u8]) -> [u8; N] {
    *keccak256(&[p, address, x]).first_chunk().expect("N < 32")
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
    fn keccak256_split_input() {
        assert_eq!(keccak256(&[b"ab", b"c"]), keccak256(&[b"abc"]))
    }
}
