use crate::hash::{CHAIN, WOTS_PK, WOTS_PRF, address, keccak256, shake256, th};
use crate::{FRAME, MSG_LEN, N, T, V, W};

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
fn digits(p: &[u8; N], root: &[u8; N], e: u32, m: &[u8; MSG_LEN], r: &[u8; N]) -> [usize; V] {
    let mut digits = [0usize; V];
    let digest = keccak256(&[r, p, root, &FRAME, m, &e.to_be_bytes()]);

    // 20 bytes gives us 80 digits. For each digest byte, grab its 4 digits.
    for i in 0..N {
        let byte = digest[i];
        for j in 0..4 {
            digits[4 * i + j] = ((byte >> (6 - 2 * j)) & 3) as usize;
        }
    }

    digits
}

pub(crate) fn wots_pk_from_sig(
    p: &[u8; N],
    root: &[u8; N],
    e: u32,
    m: &[u8; MSG_LEN],
    r: &[u8; N],
    values: &[[u8; N]; V],
) -> Option<[u8; N]> {
    let digits = digits(p, root, e, m, r);

    if digits.iter().sum::<usize>() != T {
        return None;
    }

    let mut ends = [[0u8; N]; V];
    for (i, digit) in digits.iter().enumerate() {
        ends[i] = chain(p, e, i, values[i], *digit, W - 1);
    }

    Some(th(p, address(WOTS_PK, e, 0, 0), ends.as_flattened()))
}
