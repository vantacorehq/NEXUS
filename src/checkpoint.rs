use crate::Store;
use anyhow::Context;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub version: u32,
    pub sequence: i64,
    pub chain_head: String,
    pub created_at_unix: u64,
    pub key_id: String,
    pub public_key: String,
    pub signature: String,
}

#[derive(Serialize)]
struct UnsignedCheckpoint<'a> {
    version: u32,
    sequence: i64,
    chain_head: &'a str,
    created_at_unix: u64,
    key_id: &'a str,
    public_key: &'a str,
}

impl SignedCheckpoint {
    pub fn create(store: &Store, private_seed_hex: &str) -> anyhow::Result<Self> {
        let seed = decode_hex::<32>(private_seed_hex)
            .context("checkpoint private key must be 32 bytes encoded as 64 hex characters")?;
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let public_key = encode_hex(verifying_key.as_bytes());
        let key_id = key_id(verifying_key.as_bytes());
        let (sequence, chain_head) = store.verify_evidence_chain()?;
        anyhow::ensure!(sequence > 0, "cannot checkpoint an empty evidence chain");
        let chain_head = chain_head.ok_or_else(|| anyhow::anyhow!("verified chain has no head"))?;
        let created_at_unix = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let unsigned = UnsignedCheckpoint {
            version: 1,
            sequence,
            chain_head: &chain_head,
            created_at_unix,
            key_id: &key_id,
            public_key: &public_key,
        };
        let signature = signing_key.sign(&serde_json::to_vec(&unsigned)?);
        Ok(Self {
            version: 1,
            sequence,
            chain_head,
            created_at_unix,
            key_id,
            public_key,
            signature: encode_hex(&signature.to_bytes()),
        })
    }

    pub fn verify(&self, store: &Store, trusted_public_key_hex: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.version == 1,
            "unsupported checkpoint version {}",
            self.version
        );
        anyhow::ensure!(
            self.sequence > 0 && self.created_at_unix > 0,
            "checkpoint metadata is invalid"
        );
        let public_bytes = decode_hex::<32>(trusted_public_key_hex)
            .context("trusted public key must be 32 bytes encoded as 64 hex characters")?;
        anyhow::ensure!(
            self.public_key == encode_hex(&public_bytes),
            "checkpoint public key does not match the independently trusted key"
        );
        let verifying_key =
            VerifyingKey::from_bytes(&public_bytes).context("invalid Ed25519 public key")?;
        anyhow::ensure!(
            self.key_id == key_id(verifying_key.as_bytes()),
            "checkpoint key ID does not match the trusted public key"
        );
        let unsigned = UnsignedCheckpoint {
            version: self.version,
            sequence: self.sequence,
            chain_head: &self.chain_head,
            created_at_unix: self.created_at_unix,
            key_id: &self.key_id,
            public_key: &self.public_key,
        };
        let message = serde_json::to_vec(&unsigned)?;
        let signature_bytes = decode_hex::<64>(&self.signature)
            .context("checkpoint signature must be 64 bytes encoded as 128 hex characters")?;
        verifying_key
            .verify_strict(&message, &Signature::from_bytes(&signature_bytes))
            .map_err(|_| anyhow::anyhow!("checkpoint Ed25519 signature is invalid"))?;
        let (current_sequence, _) = store
            .verify_evidence_chain()
            .context("current evidence chain failed verification")?;
        anyhow::ensure!(
            current_sequence >= self.sequence,
            "database is older than the signed checkpoint ({} < {})",
            current_sequence,
            self.sequence
        );
        let actual_head = store.evidence_hash_at_sequence(self.sequence)?;
        anyhow::ensure!(
            actual_head.as_deref() == Some(self.chain_head.as_str()),
            "database history does not match the signed checkpoint at sequence {}",
            self.sequence
        );
        Ok(())
    }

    pub fn write_new(&self, path: &Path) -> anyhow::Result<()> {
        let mut file = open_private_file(path)
            .with_context(|| format!("creating checkpoint file {}", path.display()))?;
        let result = (|| -> anyhow::Result<()> {
            file.write_all(&serde_json::to_vec_pretty(self)?)?;
            file.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            drop(file);
            let _ = fs::remove_file(path);
        }
        result
    }
}

fn key_id(public_key: &[u8; 32]) -> String {
    encode_hex(&Sha256::digest(public_key))
}

fn decode_hex<const N: usize>(input: &str) -> anyhow::Result<[u8; N]> {
    anyhow::ensure!(
        input.len() == N * 2,
        "expected {} hexadecimal characters",
        N * 2
    );
    let bytes = input.as_bytes();
    let mut output = [0_u8; N];
    for index in 0..N {
        output[index] = (hex_nibble(bytes[index * 2])? << 4) | hex_nibble(bytes[index * 2 + 1])?;
    }
    Ok(output)
}

fn hex_nibble(byte: u8) -> anyhow::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => anyhow::bail!("invalid hexadecimal character"),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(unix)]
fn open_private_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Event, Policy};
    use serde_json::json;

    fn private_seed() -> String {
        encode_hex(&[7_u8; 32])
    }

    fn event(id: &str) -> Event {
        serde_json::from_value(json!({
            "event_id": id, "tenant_id": "tenant-a", "actor_id": "agent-1",
            "event_type": "tool.call", "resource": "test/resource",
            "occurred_at": 1_797_500_000, "cost_usd": 0.1,
            "attributes": {"source":"checkpoint-test","provenance_verified":true}
        }))
        .unwrap()
    }

    #[test]
    fn signed_checkpoint_verifies_after_new_events_are_appended() {
        let mut store = Store::open(":memory:").unwrap();
        let first = event("first");
        store
            .ingest(&first, &Policy::default().evaluate(&first))
            .unwrap();
        let checkpoint = SignedCheckpoint::create(&store, &private_seed()).unwrap();
        let second = event("second");
        store
            .ingest(&second, &Policy::default().evaluate(&second))
            .unwrap();
        assert!(checkpoint.verify(&store, &checkpoint.public_key).is_ok());
    }

    #[test]
    fn signed_checkpoint_rejects_tampering_and_untrusted_keys() {
        let mut store = Store::open(":memory:").unwrap();
        let event = event("signed");
        store
            .ingest(&event, &Policy::default().evaluate(&event))
            .unwrap();
        let checkpoint = SignedCheckpoint::create(&store, &private_seed()).unwrap();
        let mut tampered = checkpoint.clone();
        tampered.chain_head = "0".repeat(64);
        assert!(tampered.verify(&store, &checkpoint.public_key).is_err());
        let other = SigningKey::from_bytes(&[9_u8; 32]);
        assert!(checkpoint
            .verify(&store, &encode_hex(other.verifying_key().as_bytes()))
            .is_err());
    }

    #[test]
    fn signed_checkpoint_detects_database_rollback() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("checkpoint.db");
        let checkpoint = {
            let mut store = Store::open(database.to_str().unwrap()).unwrap();
            for id in ["one", "two"] {
                let event = event(id);
                store
                    .ingest(&event, &Policy::default().evaluate(&event))
                    .unwrap();
            }
            SignedCheckpoint::create(&store, &private_seed()).unwrap()
        };
        let connection = rusqlite::Connection::open(&database).unwrap();
        connection
            .execute("DELETE FROM evidence WHERE sequence=2", [])
            .unwrap();
        drop(connection);
        let rolled_back = Store::open(database.to_str().unwrap()).unwrap();
        assert!(checkpoint
            .verify(&rolled_back, &checkpoint.public_key)
            .is_err());
    }

    #[test]
    fn checkpoint_file_never_overwrites_existing_content() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("existing.json");
        fs::write(&path, b"preserve").unwrap();
        let mut store = Store::open(":memory:").unwrap();
        let event = event("one");
        store
            .ingest(&event, &Policy::default().evaluate(&event))
            .unwrap();
        let checkpoint = SignedCheckpoint::create(&store, &private_seed()).unwrap();
        assert!(checkpoint.write_new(&path).is_err());
        assert_eq!(fs::read(path).unwrap(), b"preserve");
    }
}
