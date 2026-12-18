use sha3::{Digest, Keccak256};

const HASH_LEN_BYTES: usize = 20; // N
const BASE: usize = 256; // W
const CHUNK_BITS: usize = BASE.ilog2() as usize;
const NUM_MSG_CHAINS: usize = (HASH_LEN_BYTES * 8) / CHUNK_BITS;
const NUM_CHECKSUM_CHAINS: usize = 0; // TODO!
const NUM_CHAINS: usize = NUM_MSG_CHAINS + NUM_CHECKSUM_CHAINS; // V

type Hash = [u8; HASH_LEN_BYTES];

fn main() {
    let secret_seed = [4u8; 32];

    // 1. WOTS+ key generation
    let pubkey = key_gen(secret_seed);

    println!("WOTS+ pubkey: {:?}", pubkey);

    // 2. Sign Message

    // 3. Verify Message
}

pub fn key_gen(secret_seed: [u8; 32]) -> Hash {
    let mut chain_tips = [[0u8; HASH_LEN_BYTES]; NUM_CHAINS];

    for i in 0..NUM_CHAINS {
        let secret = *Keccak256::new()
            .chain_update(secret_seed)
            .chain_update((i as u32).to_be_bytes())
            .finalize()
            .first_chunk()
            .unwrap();

        chain_tips[i] = hash_chain(secret, BASE - 1);
    }

    hash(chain_tips.as_flattened())
}

fn hash_chain(secret: Hash, step_count: usize) -> Hash {
    let mut value = secret;

    for _ in 0..step_count {
        value = hash(&value);
    }

    value
}

fn hash(input: &[u8]) -> Hash {
    *Keccak256::digest(input).first_chunk().unwrap()
}
