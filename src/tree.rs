use crate::hash::{TREE, address, th};
use crate::{H, N};

/// Builds a whole tree, from leaves to root (for key generation)
fn merkle() {
    todo!()
}

/// Makes one parent from two children (for key generation, sign, and verify)
/// z = the parent's level, j = the parent's index within its level
fn tree_node(p: &[u8; N], children: &[u8; 2 * N], z: usize, j: usize) -> [u8; N] {
    let address = address(TREE, 0, z as u32, j as u32);

    th(p, address, children)
}

/// Collects a leaf's 32 siblings (for signer)
fn path() {
    todo!()
}

/// Walks from a leaf up to the root (for verifier)
pub(crate) fn climb(p: &[u8; N], leaf: &[u8; N], e: u32, path: &[[u8; N]; H]) -> [u8; N] {
    let mut node = *leaf;
    let mut position = e as usize;

    for (i, sibling) in path.iter().enumerate() {
        let mut children = [0u8; 2 * N];
        let z = i + 1;
        let j = position / 2;

        if position % 2 == 0 {
            children[..N].copy_from_slice(&node);
            children[N..].copy_from_slice(sibling);
        } else {
            children[..N].copy_from_slice(sibling);
            children[N..].copy_from_slice(&node);
        }
        node = tree_node(p, &children, z, j);
        position /= 2;
    }

    node
}
