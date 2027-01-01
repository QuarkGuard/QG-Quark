//! Command-line interface for the experimental QG-Quark file container.
//! Inputs are buffered in memory and limited to 64 MiB. This tool is not
//! suitable for protecting real secrets.

mod format;

use clap::{Parser, Subcommand};
use format::{build_file, parse_file, FormatError, NONCE_LEN, SALT_LEN};
use rand::{rngs::OsRng, RngCore};
use qg_quark_aead::{QuarkAead, QuarkAeadError};
use qg_quark_kdf::{QuarkKdf, QuarkKdfError};
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "qg-quark-file",
    about = "Experimental QG-Quark file encryption and decryption. Not for real secrets; see DISCLAIMER.md"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Encrypt {
        input: PathBuf,
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },
    Decrypt {
        input: PathBuf,
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug)]
enum CliError {
    Io(io::Error),
    PasswordRead(io::Error),
    PasswordMismatch,
    Kdf(QuarkKdfError),
    Aead(QuarkAeadError),
    Format(FormatError),
    OutputExists(PathBuf),
    InputTooLarge { path: PathBuf, limit: u64 },
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Io(e) => write!(f, "I/O error: {e}"),
            CliError::PasswordRead(e) => write!(f, "could not read password: {e}"),
            CliError::PasswordMismatch => write!(f, "passwords do not match"),
            CliError::Kdf(e) => write!(f, "key derivation failed (Argon2id/HKDF): {e}"),
            CliError::Aead(e) => write!(f, "encryption or decryption failed: {e}"),
            CliError::Format(e) => write!(f, "invalid file format: {e}"),
            CliError::OutputExists(p) => {
                write!(f, "output file {p:?} already exists; pass --force to replace it")
            }
            CliError::InputTooLarge { path, limit } => {
                write!(f, "input file {path:?} exceeds the {limit}-byte limit")
            }
        }
    }
}

fn read_password(prompt: &str) -> Result<String, CliError> {
    print!("{prompt}");
    io::stdout().flush().map_err(CliError::PasswordRead)?;
    rpassword::read_password().map_err(CliError::PasswordRead)
}

fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, CliError> {
    let kdf = QuarkKdf::default_params();
    let master = kdf.derive_master_secret(password, salt).map_err(CliError::Kdf)?;
    let key_bytes = master
        .derive_subkey(b"qg-quark-file:encryption-key-v1", 32)
        .map_err(CliError::Kdf)?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&key_bytes);
    Ok(key)
}

fn print_disclaimer() {
    eprintln!("QG-Quark is experimental and has not undergone an independent security audit.");
    eprintln!("    Do not use it to protect real secrets.\n");
}

const MAX_INPUT_SIZE: u64 = 64 * 1024 * 1024;

fn read_limited(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let file = fs::File::open(path).map_err(CliError::Io)?;
    let mut limited = file.take(limit + 1);
    let mut data = Zeroizing::new(Vec::new());
    limited.read_to_end(&mut data).map_err(CliError::Io)?;
    if data.len() as u64 > limit {
        return Err(CliError::InputTooLarge { path: path.to_path_buf(), limit });
    }
    Ok(data)
}

fn write_atomic(output: &Path, data: &[u8], force: bool) -> Result<(), CliError> {
    let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut temp = NamedTempFile::new_in(parent).map_err(CliError::Io)?;
    temp.write_all(data).map_err(CliError::Io)?;
    temp.as_file().sync_all().map_err(CliError::Io)?;

    let result = if force {
        temp.persist(output)
    } else {
        temp.persist_noclobber(output)
    };
    result.map(|_| ()).map_err(|error| {
        if error.error.kind() == io::ErrorKind::AlreadyExists {
            CliError::OutputExists(output.to_path_buf())
        } else {
            CliError::Io(error.error)
        }
    })
}

fn run_encrypt(input: PathBuf, output: PathBuf, force: bool) -> Result<(), CliError> {
    let plaintext = read_limited(&input, MAX_INPUT_SIZE)?;

    let password = Zeroizing::new(read_password("Encryption password: ")?);
    let confirm = Zeroizing::new(read_password("Confirm password: ")?);
    if password.as_str() != confirm.as_str() {
        return Err(CliError::PasswordMismatch);
    }

    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let key = derive_key(&password, &salt)?;

    let aead = QuarkAead::new(*key);

    let mut header_for_aad = Vec::with_capacity(4 + 1 + SALT_LEN + NONCE_LEN);
    header_for_aad.extend_from_slice(format::MAGIC);
    header_for_aad.push(format::VERSION);
    header_for_aad.extend_from_slice(&salt);
    header_for_aad.extend_from_slice(&nonce);

    let ciphertext_and_tag = aead
        .encrypt_with_nonce(&nonce, &plaintext, &header_for_aad)
        .map_err(CliError::Aead)?;

    let file_bytes = build_file(&salt, &nonce, &ciphertext_and_tag);
    write_atomic(&output, &file_bytes, force)?;

    println!("Encrypted: {input:?} -> {output:?} ({} bytes)", file_bytes.len());
    Ok(())
}

fn run_decrypt(input: PathBuf, output: PathBuf, force: bool) -> Result<(), CliError> {
    let file_bytes = read_limited(&input, MAX_INPUT_SIZE + format::HEADER_LEN as u64 + 32)?;
    let parsed = parse_file(&file_bytes).map_err(CliError::Format)?;

    let password = Zeroizing::new(read_password("Decryption password: ")?);
    let key = derive_key(&password, parsed.salt)?;

    let aead = QuarkAead::new(*key);

    let plaintext = aead
        .decrypt_with_nonce(&parsed.nonce, parsed.ciphertext_and_tag, parsed.header_bytes)
        .map_err(CliError::Aead)?;
    let plaintext = Zeroizing::new(plaintext);

    write_atomic(&output, &plaintext, force)?;
    println!("Decrypted: {input:?} -> {output:?} ({} bytes)", plaintext.len());
    Ok(())
}

fn main() {
    print_disclaimer();
    let cli = Cli::parse();

    let result = match cli.command {
        Command::Encrypt { input, output, force } => run_encrypt(input, output, force),
        Command::Decrypt { input, output, force } => run_decrypt(input, output, force),
    };

    if let Err(e) = result {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}
