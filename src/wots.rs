use crate::hash::{CHAIN, WOTS_PRF, address, shake256, th};
use crate::{N, V};

// Who calls WOTS+? LeanXMSS's...
// keygen - creates leaves
// sign - walks from secrets to message height
// verify - walks from message height to leaf, and up the tree

// BUILDING BLOCKS

// p = public parameter, s = secret seed, e = leaf index aka epoch
fn secrets(p: &[u8; N], s: &[u8; 32], e: u32) -> [[u8; N]; V] {
    let mut secrets = [[0u8; N]; V];

    let address = address(WOTS_PRF, e, 0, 0);

    shake256(&[p, &address, s], secrets.as_flattened_mut());

    secrets
}

// p = public parameter, e = leaf index aka epoch, i = chain number (0-79)
fn chain(p: &[u8; N], e: u32, i: u32, mut value: [u8; N], start: u32, stop: u32) -> [u8; N] {
    for j in start..stop {
        let address = address(CHAIN, e, i, j);

        value = th(p, address, &value);
    }

    value
}

fn compress() {
    todo!()
}

// OPERATIONS (TODO)
