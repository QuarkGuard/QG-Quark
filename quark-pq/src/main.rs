//! `qgpq`: hybrid post-quantum file encryption CLI.
//!
//! Usage:
//!   qgpq keygen <name>                       writes <name>.pub and <name>.sec
//!   qgpq encrypt <recipient.pub> <in> <out>
//!   qgpq decrypt <name.sec> <in> <out>

use std::env;
use std::fs;
use std::io::{Read, Write};
use zeroize::Zeroizing;
use tempfile::NamedTempFile;
use std::path::Path;
use std::process::ExitCode;

const MAX_FILE: u64 = 64 * 1024 * 1024;

fn usage() -> ExitCode {
    eprintln!("usage:\n  qgpq keygen <name>\n  qgpq encrypt <recipient.pub> <in> <out>\n  qgpq decrypt <name.sec> <in> <out>");
    ExitCode::from(2)
}

fn read_limited(path: &str, limit: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    let file = fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut data = Zeroizing::new(Vec::new());
    file.take(limit + 1).read_to_end(&mut data).map_err(|e| e.to_string())?;
    if data.len() as u64 > limit { return Err(format!("{path}: exceeds size limit")); }
    Ok(data)
}

fn write_new(path: &str, data: &[u8], _secret: bool) -> Result<(), String> {
    let parent = Path::new(path).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut f = NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    f.write_all(data).map_err(|e| e.to_string())?;
    f.as_file().sync_all().map_err(|e| e.to_string())?;
    f.persist_noclobber(path).map_err(|e| e.to_string())?;
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    match args.get(1).map(String::as_str) {
        Some("keygen") if args.len() == 3 => {
            let (sk, pk) = qg_quark_pq::keygen();
            write_new(&format!("{}.pub", args[2]), &pk.to_bytes(), false)?;
            write_new(&format!("{}.sec", args[2]), &sk.to_bytes(), true)?;
            println!("wrote {0}.pub and {0}.sec", args[2]);
            Ok(())
        }
        Some("encrypt") if args.len() == 5 => {
            let pk = qg_quark_pq::PublicKey::from_bytes(&read_limited(&args[2], qg_quark_pq::PUBLIC_KEY_LEN as u64)?).map_err(|e| e.to_string())?;
            let data = read_limited(&args[3], MAX_FILE)?;
            let ct = qg_quark_pq::encrypt(&pk, &data, b"").map_err(|e| e.to_string())?;
            write_new(&args[4], &ct, false)
        }
        Some("decrypt") if args.len() == 5 => {
            let sk_bytes = read_limited(&args[2], qg_quark_pq::SECRET_KEY_LEN as u64)?;
            let sk = qg_quark_pq::SecretKey::from_bytes(&sk_bytes).map_err(|e| e.to_string())?;
            let ct = read_limited(&args[3], MAX_FILE + qg_quark_pq::HEADER_LEN as u64 + 16)?;
            let pt = qg_quark_pq::decrypt(&sk, &ct, b"").map_err(|e| e.to_string())?;
            write_new(&args[4], &pt, true)
        }
        _ => Err("bad arguments".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        return usage();
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e == "bad arguments" => usage(),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
