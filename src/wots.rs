use crate::hash::{WOTS_PRF, address, shake256, th};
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

fn chain() {
    todo!()
}

fn compress() {
    todo!()
}

// OPERATIONS (TODO)
