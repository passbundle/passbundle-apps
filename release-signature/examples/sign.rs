//! Throwaway keys and signatures for tests on this computer only
//! (`tools/desktop-update-test.sh`): never for a real release, which the
//! release workflows and the meta repo's offline tool sign.
//!
//!   cargo run --features sign --example sign -- key <dir>
//!       a throwaway key in <dir>/test-key.seeds (ML-DSA-87's seed and
//!       P-384's scalar, in hex, one per line); prints its public key in
//!       base64, for a test build's PB_UPDATE_KEY
//!   cargo run --features sign --example sign -- sign <dir> <use> <file> <out>
//!       <out>: the .csig of <file> for <use> (desktop, agent, cli, or
//!       site-rules), signed with <dir>/test-key.seeds

use std::{error::Error, fs, path::Path, process::ExitCode};

use passbundle_release_signature::{sign::KeyPair, Purpose};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args.as_slice() {
        ["key", dir] => key(Path::new(dir)),
        ["sign", dir, purpose, file, out] => {
            sign(Path::new(dir), purpose, Path::new(file), Path::new(out))
        }
        _ => {
            eprintln!("usage: sign key <dir> | sign sign <dir> <use> <file> <out>");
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
        return Err("a seed of the wrong length".into());
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

fn key(dir: &Path) -> Result<(), Box<dyn Error>> {
    // Seeds this example can read back: a random seed and scalar, as
    // KeyPair::generate draws them, kept for this test run only.
    let pair = loop {
        use rand_core::{OsRng, RngCore};
        let (mut seed, mut scalar) = ([0u8; 32], [0u8; 48]);
        OsRng.fill_bytes(&mut seed);
        OsRng.fill_bytes(&mut scalar);
        if let Some(pair) = KeyPair::from_seeds(&seed, &scalar) {
            fs::create_dir_all(dir)?;
            fs::write(
                dir.join("test-key.seeds"),
                format!("{}\n{}\n", hex(&seed), hex(&scalar)),
            )?;
            break pair;
        }
    };
    println!("{}", pair.public_base64());
    Ok(())
}

fn sign(dir: &Path, purpose: &str, file: &Path, out: &Path) -> Result<(), Box<dyn Error>> {
    let purpose = match purpose {
        "desktop" => Purpose::DesktopRelease,
        "agent" => Purpose::AgentRelease,
        "cli" => Purpose::CliRelease,
        "site-rules" => Purpose::SiteRules,
        _ => return Err(format!("no use {purpose}").into()),
    };
    let seeds = fs::read_to_string(dir.join("test-key.seeds"))?;
    let mut lines = seeds.lines();
    let seed = unhex::<32>(lines.next().unwrap_or_default())?;
    let scalar = unhex::<48>(lines.next().unwrap_or_default())?;
    let pair = KeyPair::from_seeds(&seed, &scalar).ok_or("not a key")?;
    fs::write(out, pair.sign_file(purpose, &fs::read(file)?))?;
    Ok(())
}
