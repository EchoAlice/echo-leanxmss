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
    let message = "abc123".as_bytes();

    // 1. Signer
    let public_key = key_gen(&secret_key);
    println!("WOTS+ Pubkey Generation: {:?} \n", public_key);

    let signature = sign(secret_key, message);
    println!("{:?} \n", signature);

    // 2. Verifier
    let result = verify(&public_key, message, &signature);
    println!("Verification result: {}", result);

    // 3. Attacker
    //
    // Naive WOTS+ (with no checksum) leaves signatures exposed to
    // corruption.  This function highlights the security vulnerability which
    // allows an attacker to create fraudulent signatures for *arbitrary*
    // messages.
    //
    // Takes ~ 2^__ hashes to find a fraudulent message.
    let (forged_message, forged_signature) = existential_forgery(message, &signature);

    let forgery_result = verify(&public_key, &forged_message, &forged_signature);
    println!("Verification of forged message: {}", forgery_result);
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

// WIP.
pub fn existential_forgery(message: &[u8], signature: &Signature) -> (Vec<u8>, Signature) {
    let message_digest = hash(message);
    let mut forged_message = Vec::<u8>::new();
    let mut forged_signature = Signature([[0u8; HASH_LEN_BYTES]; NUM_CHAINS]);
    let mut counter: u64 = 0;
    let mut forgery_found = false;

    while forgery_found == false {
        forged_message = counter.to_be_bytes().to_vec();
        let forged_msg_digest = hash(&forged_message);

        for i in 0..NUM_CHAINS {
            if message_digest[i] > forged_msg_digest[i] {
                counter += 1;
                break;
            } else {
                let steps = forged_msg_digest[i] as usize - message_digest[i] as usize;
                forged_signature.0[i] = hash_chain(signature.0[i], steps);
            }
        }
    }

    (forged_message, forged_signature)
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
