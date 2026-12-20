use sha3::{Digest, Keccak256};

const HASH_LEN_BYTES: usize = 20; // N
const BASE: usize = 256; // W
const CHAIN_STEPS: usize = BASE - 1;
const CHUNK_BITS: usize = BASE.ilog2() as usize;
const NUM_MSG_CHAINS: usize = (HASH_LEN_BYTES * 8) / CHUNK_BITS;
const NUM_CHECKSUM_CHAINS: usize = 0; // TODO!
const NUM_CHAINS: usize = NUM_MSG_CHAINS + NUM_CHECKSUM_CHAINS; // V

type Hash = [u8; HASH_LEN_BYTES];

#[derive(Debug)]
pub struct PublicKey(Hash);

pub struct SecretKey {
    seed: [u8; 32],
}

#[derive(Debug)]
pub struct Signature([Hash; NUM_CHAINS]);

fn main() {
    let secret_key = SecretKey { seed: [4u8; 32] };

    // 1. WOTS+ key generation
    let public_key = key_gen(&secret_key);
    println!("WOTS+ Pubkey Generation: {:?} \n", public_key);

    // 2. Sign Message
    let message = "abc123".as_bytes();
    let signature = sign(secret_key, message);
    println!("Message to sign: {:?} \n", message);
    println!("{:?} \n", signature);

    // 3. Verify Message
    let result = verify(&public_key, message, &signature);
    println!("Verification result: {}", result);
}

pub fn key_gen(secret_key: &SecretKey) -> PublicKey {
    let mut chain_tips = [[0u8; HASH_LEN_BYTES]; NUM_CHAINS];

    for i in 0..NUM_CHAINS {
        let secret = secret_start(secret_key, i);
        chain_tips[i] = hash_chain(secret, CHAIN_STEPS);
    }

    PublicKey(hash(chain_tips.as_flattened()))
}

pub fn sign(secret_key: SecretKey, message: &[u8]) -> Signature {
    let mut signature = [[0u8; HASH_LEN_BYTES]; NUM_CHAINS];
    let digest = hash(message);

    for i in 0..NUM_CHAINS {
        let secret = secret_start(&secret_key, i);
        signature[i] = hash_chain(secret, digest[i] as usize);
    }

    Signature(signature)
}

pub fn verify(public_key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
    let digest = hash(message);
    let mut chain_tips = [[0u8; HASH_LEN_BYTES]; NUM_CHAINS];

    for i in 0..NUM_CHAINS {
        let steps = CHAIN_STEPS - digest[i] as usize;
        chain_tips[i] = hash_chain(signature.0[i], steps);
    }

    hash(chain_tips.as_flattened()) == public_key.0
}

fn secret_start(secret_key: &SecretKey, chain_index: usize) -> Hash {
    *Keccak256::new()
        .chain_update(secret_key.seed)
        .chain_update((chain_index as u32).to_be_bytes())
        .finalize()
        .first_chunk()
        .unwrap()
}

fn hash_chain(start: Hash, step_count: usize) -> Hash {
    let mut value = start;

    for _ in 0..step_count {
        value = hash(&value);
    }

    value
}

fn hash(input: &[u8]) -> Hash {
    *Keccak256::digest(input).first_chunk().unwrap()
}
