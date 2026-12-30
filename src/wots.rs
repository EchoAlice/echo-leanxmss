use crate::hash::{CHAIN, WOTS_PK, WOTS_PRF, address, keccak256, shake256, th};
use crate::{FRAME, MSG_LEN, N, V, W};

// p = public parameter, s = secret seed, e = leaf index aka epoch
fn secrets(p: &[u8; N], s: &[u8; 32], e: u32) -> [[u8; N]; V] {
    let mut secrets = [[0u8; N]; V];

    let address = address(WOTS_PRF, e, 0, 0);

    shake256(&[p, &address, s], secrets.as_flattened_mut());

    secrets
}

// p = public parameter, e = leaf index aka epoch, i = chain number (0-79)
fn chain(p: &[u8; N], e: u32, i: usize, mut value: [u8; N], start: usize, stop: usize) -> [u8; N] {
    for j in start..stop {
        let address = address(CHAIN, e, i as u32, j as u32);

        value = th(p, address, &value);
    }

    value
}

fn wots_pk(p: &[u8; N], s: &[u8; 32], e: u32) -> [u8; N] {
    let secrets = secrets(p, s, e);
    let mut ends = [[0u8; N]; V];

    for (i, secret) in secrets.into_iter().enumerate() {
        ends[i] = chain(p, e, i, secret, 0, W - 1);
    }

    th(p, address(WOTS_PK, e, 0, 0), ends.as_flattened())
}

/// Converts a message into its 80 2-bit chain positions.
///
/// This function ties a message digest to the signer's (i) public key and
/// (ii) leaf position to keep an attacker from guessing alternative messages
/// for (i) all signatures throughout the network, or (ii) all one-time
/// signatures associated with an individual's public key, simultaneously.
fn digits(p: &[u8; N], root: &[u8; N], e: u32, m: &[u8; MSG_LEN], r: &[u8; N]) -> [u8; N] {
    // TODO: extract the 80 digits from the digest's first 20 bytes, then drop the `_`.
    let _digest = keccak256(&[r, p, root, &FRAME, m, &e.to_be_bytes()]);

    todo!()
}

fn wots_pk_from_sig() -> Option<[u8; N]> {
    todo!()
}
