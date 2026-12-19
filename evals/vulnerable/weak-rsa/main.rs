// Intentionally vulnerable sample for pqc-migration evals. Do not deploy.
// (Illustrative snippet; not compiled by the eval harness.)
use rsa::RsaPrivateKey;
use sha1::{Digest, Sha1};

fn main() {
    let mut rng = rand::thread_rng();
    let _key = RsaPrivateKey::new(&mut rng, 2048).expect("keygen");
    let _digest = Sha1::digest(b"legacy");
}
