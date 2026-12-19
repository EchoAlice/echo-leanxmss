use sha3::{Digest, Keccak256};

const HASH_LEN_BYTES: usize = 20; // N
const BASE: usize = 256; // W
const CHUNK_BITS: usize = BASE.ilog2() as usize;
const NUM_MSG_CHAINS: usize = (HASH_LEN_BYTES * 8) / CHUNK_BITS;
const NUM_CHECKSUM_CHAINS: usize = 0; // TODO!
const NUM_CHAINS: usize = NUM_MSG_CHAINS + NUM_CHECKSUM_CHAINS; // V

type Hash = [u8; HASH_LEN_BYTES];

pub struct SecretKey {
    seed: [u8; 32],
}

fn main() {
    let secret_key = SecretKey { seed: [4u8; 32] };

    // 1. WOTS+ key generation
    let pubkey = key_gen(&secret_key);
    println!("WOTS+ Pubkey Generation: {:?} \n", pubkey);

    // 2. Sign Message
    let message = "abc123".as_bytes();
    let signature = sign(secret_key, message);
    println!("Message to sign: {:?} \n", message);
    println!("Signature: {:?}", signature);

    // 3. Verify Message
}

pub fn key_gen(secret_key: &SecretKey) -> Hash {
    let mut chain_tips = [[0u8; HASH_LEN_BYTES]; NUM_CHAINS];

    for i in 0..NUM_CHAINS {
        let secret = secret_start(secret_key, i);
        chain_tips[i] = hash_chain(secret, BASE - 1);
    }

    hash(chain_tips.as_flattened())
}

pub fn sign(secret_key: SecretKey, message: &[u8]) -> [Hash; NUM_CHAINS] {
    let mut signature = [[0u8; HASH_LEN_BYTES]; NUM_CHAINS];
    let digest = hash(message);

    for i in 0..NUM_CHAINS {
        let secret = secret_start(&secret_key, i);
        signature[i] = hash_chain(secret, digest[i] as usize);
    }

    signature
}

fn secret_start(secret_key: &SecretKey, chain_index: usize) -> Hash {
    *Keccak256::new()
        .chain_update(secret_key.seed)
        .chain_update((chain_index as u32).to_be_bytes())
        .finalize()
        .first_chunk()
        .unwrap()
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
