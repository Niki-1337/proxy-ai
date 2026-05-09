use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug)]
struct CsrArgs {
    cn: String,
    out: PathBuf,
    key_out: PathBuf,
    force: bool,
}

fn main() -> Result<()> {
    let mut args = env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() || args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print_help();
        return Ok(());
    }

    match args.as_slice() {
        [cmd, subcmd, rest @ ..] if cmd == "cert" && subcmd == "csr" => {
            let csr_args = parse_csr_args(rest)?;
            generate_csr(csr_args)
        }
        _ => {
            args.insert(0, "ai-gateway".to_string());
            bail!(
                "unknown command: {}\n\nRun `ai-gateway --help`.",
                args.join(" ")
            )
        }
    }
}

fn print_help() {
    println!(
        r#"ai-gateway operational CLI

Usage:
  ai-gateway cert csr --cn "AI Gateway MITM Intermediate" --out ai-gateway.csr --key-out ai-gateway.key [--force]

Commands:
  cert csr   Generate a private key and CSR for a customer-signed MITM intermediate CA.
"#
    );
}

fn parse_csr_args(args: &[String]) -> Result<CsrArgs> {
    let mut cn = None;
    let mut out = None;
    let mut key_out = None;
    let mut force = false;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--cn" => {
                i += 1;
                cn = Some(required_value(args, i, "--cn")?.to_string());
            }
            "--out" => {
                i += 1;
                out = Some(PathBuf::from(required_value(args, i, "--out")?));
            }
            "--key-out" => {
                i += 1;
                key_out = Some(PathBuf::from(required_value(args, i, "--key-out")?));
            }
            "--force" => force = true,
            other => bail!("unknown cert csr option `{other}`"),
        }
        i += 1;
    }

    let cn = cn.context("--cn is required")?;
    if cn.trim().is_empty() {
        bail!("--cn must not be empty");
    }

    Ok(CsrArgs {
        cn,
        out: out.context("--out is required")?,
        key_out: key_out.context("--key-out is required")?,
        force,
    })
}

fn required_value<'a>(args: &'a [String], index: usize, flag: &str) -> Result<&'a str> {
    args.get(index)
        .filter(|value| !value.starts_with("--"))
        .map(String::as_str)
        .with_context(|| format!("{flag} requires a value"))
}

fn generate_csr(args: CsrArgs) -> Result<()> {
    ensure_can_write(&args.out, args.force)?;
    ensure_can_write(&args.key_out, args.force)?;

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, args.cn.as_str());
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];

    let csr = params.serialize_request(&key)?;
    write_private_file(&args.key_out, key.serialize_pem().as_bytes())
        .with_context(|| format!("writing private key to {}", args.key_out.display()))?;
    write_regular_file(&args.out, csr.pem()?.as_bytes())
        .with_context(|| format!("writing CSR to {}", args.out.display()))?;

    println!("CSR written: {}", args.out.display());
    println!("Private key written: {}", args.key_out.display());
    println!(
        "Keep the private key on the gateway side. Send only the CSR to the corporate CA team."
    );
    println!(
        "Signing requirement: BasicConstraints CA:TRUE pathlen:0, KeyUsage keyCertSign,cRLSign,digitalSignature."
    );
    Ok(())
}

fn ensure_can_write(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists. Use --force to overwrite intentionally.",
            path.display()
        );
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn write_regular_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}
