//! Share the core's hybrid implementation without its vault or platform
//! dependencies. The agent maps any failure to a refused setup.

#[derive(Debug)]
pub enum Error {
    NewerApp,
    Damaged(&'static str),
    Refused(&'static str),
}

type Result<T> = std::result::Result<T, Error>;

include!("../../core/src/hybrid/hpke.rs");

#[cfg(test)]
mod tests {
    use super::*;

    /// The agent's own build of the shared code makes the vectors' reply
    /// byte for byte from its randomness, as the core's does piece 1's wraps,
    /// so the agent's lockfile can't drift into a different wrap.
    #[test]
    fn the_agents_build_makes_the_vectors_reply_byte_for_byte() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/native-messaging-v2.json"))
                .unwrap();
        let b64 = |v: &serde_json::Value| STANDARD.decode(v.as_str().unwrap()).unwrap();
        let public = b64(&v["setup"]["publicKey"]);
        let user = v["setup"]["userId"].as_str().unwrap();
        let key: [u8; 64] = b64(&v["sessionKey"]).try_into().unwrap();
        let randomness: [u8; 80] = b64(&v["randomness"]).try_into().unwrap();
        let made = wrap_with(&public, Purpose::AgentSession, &[user], &key, &randomness).unwrap();
        assert_eq!(made, v["sharedSecret"].as_str().unwrap());
        let seed: [u8; 32] = b64(&v["seed"]).try_into().unwrap();
        let caller = HybridKey::from_seed(&seed).unwrap();
        assert_eq!(caller.public_key(), public);
        // Another user, or another purpose, makes a wrap that doesn't open.
        for (purpose, context) in [
            (Purpose::AgentSession, "another user"),
            (Purpose::OrganizationKey, user),
        ] {
            let other = wrap_with(&public, purpose, &[context], &key, &randomness).unwrap();
            assert_ne!(other, made);
            assert!(caller.open(&other, Purpose::AgentSession, &[user]).is_err());
        }
    }
}
