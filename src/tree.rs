use crate::{H, N};

/// Builds a whole tree, from leaves to root
fn merkle() {
    todo!()
}

/// Makes one parent from two children
fn tree_node() {
    todo!()
}

/// Collects a leaf's 32 siblings (signer)
fn path() {
    todo!()
}

/// Walks from a leaf up to the root (verifier)
pub(crate) fn climb(_p: &[u8; N], _leaf: &[u8; N], _e: u32, _path: &[[u8; N]; H]) -> [u8; N] {
    todo!()
}
