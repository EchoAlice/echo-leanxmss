use sha3::{Digest, Keccak256};

const HASH_LEN_BYTES: usize = 20; // N
const BASE: usize = 256; // W
const CHUNK_BITS: usize = BASE.ilog2() as usize;
const NUM_MSG_CHAINS: usize = (HASH_LEN_BYTES * 8) / CHUNK_BITS;
const NUM_CHECKSUM_CHAINS: usize = 0; // TODO!
const NUM_CHAINS: usize = NUM_MSG_CHAINS + NUM_CHECKSUM_CHAINS; // V

fn main() {
    // 1. WOTS+ key generation
    key_gen();

    // 2. Sign Message

    // 3. Verify Message
}

// TODO: Figure out the right signature here.
pub fn key_gen() {
    let secret_seed = [4u8; 32];
    let mut chain_tips = [[0u8; HASH_LEN_BYTES]; NUM_CHAINS];

    // TODO: Do we have to do special things for the checksum chains?
    for i in 0..NUM_CHAINS {
        let secret = Keccak256::new()
            .chain_update(secret_seed)
            .chain_update(i.to_be_bytes())
            .finalize()
            .into();
        chain_tips[i] = hash_chain(secret, BASE);
    }

    // TODO: Create digest of chain_tips. Truncate
    let public_key = "todo!";
    println!("WOTS pubkey: {}", public_key);
}

fn hash_chain(secret: [u8; 32], step_count: usize) -> [u8; HASH_LEN_BYTES] {
    let mut value = secret;

    // TODO: Truncate every hash!
    for _ in 0..step_count {
        value = Keccak256::digest(value).into();
    }

    value
}
