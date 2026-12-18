//! A release for the update task's end-to-end test (the meta repo's tier 2
//! on Windows, `installer/windows/tests/Test-AgentUpdate.ps1`), signed with a
//! throwaway key that only that test's build of the agent has compiled in
//! (the test-update feature). Never for a real release: those are signed
//! offline with the meta repo's tools/release-signing (README, "The update
//! key").
//!
//!   cargo run --example test-release -- key <dir>
//!       a throwaway composite key: <dir>/key.pub, the public key's base64 on
//!       one line, for PB_TEST_UPDATE_KEY, and <dir>/key.seeds, its ML-DSA-87
//!       seed and P-384 scalar in hex, for this run only
//!   cargo run --example test-release -- sign <dir> <zip> <version> <site> <out>
//!       <out>/windows-x86_64.json, naming <site>/<the zip's name> at
//!       <version> with its size and SHA-256, and its composite signature with
//!       <dir>/key.seeds, <out>/windows-x86_64.json.csig

use std::{error::Error, fs, path::Path, process::ExitCode};

use passbundle_release_signature::{sign::KeyPair, Purpose};
use sha2::{Digest, Sha256};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["key", dir] => key(Path::new(dir)),
        ["sign", dir, zip, version, site, out] => sign(
            Path::new(dir),
            Path::new(zip),
            version,
            site,
            Path::new(out),
        ),
        _ => {
            eprintln!("usage: test-release key <dir> | sign <dir> <zip> <version> <site> <out>");
            return ExitCode::from(2);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn Error>> {
    let text = text.trim();
    if text.len() != 2 * N {
        return Err("key.seeds isn't a key's".into());
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

fn key(dir: &Path) -> Result<(), Box<dyn Error>> {
    use rand::RngCore;
    let mut rng = rand::rngs::OsRng;
    let (pair, seed, scalar) = loop {
        let (mut seed, mut scalar) = ([0u8; 32], [0u8; 48]);
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut scalar);
        if let Some(pair) = KeyPair::from_seeds(&seed, &scalar) {
            break (pair, seed, scalar);
        }
    };
    fs::create_dir_all(dir)?;
    fs::write(dir.join("key.pub"), pair.public_base64())?;
    fs::write(
        dir.join("key.seeds"),
        format!("{}\n{}\n", hex(&seed), hex(&scalar)),
    )?;
    Ok(())
}

fn sign(
    dir: &Path,
    zip: &Path,
    version: &str,
    site: &str,
    out: &Path,
) -> Result<(), Box<dyn Error>> {
    let bytes = fs::read(zip)?;
    let name = zip
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("the zip has no name")?;
    let sha256: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let manifest = serde_json::json!({
        "product": "passbundle-agent",
        "version": version,
        "target": "windows-x86_64",
        "url": format!("{}/{name}", site.trim_end_matches('/')),
        "size": bytes.len(),
        "sha256": sha256,
    })
    .to_string();
    let seeds = fs::read_to_string(dir.join("key.seeds"))?;
    let mut lines = seeds.lines();
    let seed = unhex::<32>(lines.next().unwrap_or_default())?;
    let scalar = unhex::<48>(lines.next().unwrap_or_default())?;
    let pair = KeyPair::from_seeds(&seed, &scalar).ok_or("key.seeds isn't a key's")?;
    let signature = pair.sign_file(Purpose::AgentRelease, manifest.as_bytes());
    fs::create_dir_all(out)?;
    fs::write(out.join("windows-x86_64.json"), &manifest)?;
    fs::write(out.join("windows-x86_64.json.csig"), signature)?;
    println!("{manifest}");
    Ok(())
}
