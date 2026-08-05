use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use zeroize::Zeroize;

use passhash_ng::{v1, v2};

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Algo {
    V1,
    V2,
}

#[derive(Parser, Debug)]
#[command(name = "passhash-ng")]
#[command(about = "Deterministic per-site password generator (PassHash NG)")]
struct Cli {
    /// Site tag / domain label
    #[arg(long, allow_hyphen_values = true)]
    site: String,

    /// Algorithm version
    #[arg(long, value_enum, default_value_t = Algo::V2)]
    algo: Algo,

    /// Output length
    #[arg(long, default_value_t = 16)]
    len: usize,

    /// Require at least one digit (default: enabled)
    #[arg(long, default_value_t = false, conflicts_with = "no_require_digit")]
    require_digit: bool,

    /// Disable digit requirement
    #[arg(long, default_value_t = false, conflicts_with = "require_digit")]
    no_require_digit: bool,

    /// Require at least one punctuation character (default: enabled; ignored if --restrict-special or --digits-only)
    #[arg(long, default_value_t = false, conflicts_with = "no_require_punct")]
    require_punct: bool,

    /// Disable punctuation requirement
    #[arg(long, default_value_t = false, conflicts_with = "require_punct")]
    no_require_punct: bool,

    /// Require both upper and lower case letters (default: enabled; ignored if --digits-only)
    #[arg(long, default_value_t = false, conflicts_with = "no_require_mixed_case")]
    require_mixed_case: bool,

    /// Disable mixed-case requirement
    #[arg(long, default_value_t = false, conflicts_with = "require_mixed_case")]
    no_require_mixed_case: bool,

    /// No special characters
    #[arg(long, default_value_t = false)]
    restrict_special: bool,

    /// Digits only
    #[arg(long, default_value_t = false)]
    digits_only: bool,

    /// Read master key from stdin (trim trailing newlines)
    #[arg(long, default_value_t = false)]
    stdin: bool,

    /// Do not print a trailing newline
    #[arg(long, default_value_t = false)]
    no_newline: bool,

    /// Print a 2-character hint (to stderr) to verify you typed the same master key
    #[arg(long, default_value_t = false)]
    hint: bool,

    /// PBKDF2 iterations (v2 only). The default matches the browser build;
    /// any other value derives DIFFERENT passwords than the web tool.
    #[arg(long, default_value_t = 210_000)]
    pbkdf2_iters: u32,
}

fn read_master_key(cli: &Cli) -> Result<String> {
    if cli.stdin {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        // Trim only common line endings (but keep internal whitespace)
        while buf.ends_with(['\n', '\r']) {
            buf.pop();
        }
        if buf.is_empty() {
            bail!("master key from stdin is empty");
        }
        return Ok(buf);
    }

    let pw = rpassword::prompt_password("Master key: ").context("prompting for master key")?;
    if pw.is_empty() {
        bail!("master key is empty");
    }
    Ok(pw)
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.len < 4 {
        bail!("--len must be >= 4");
    }
    if matches!(cli.algo, Algo::V1) && cli.len > 27 {
        // The v1 base is the 27-char unpadded base64 of a SHA-1 digest; the
        // browser produces garbage (NUL bytes) past that — nothing to match.
        bail!("--len must be <= 27 for v1 (the v1 hash is 27 base64 chars)");
    }

    let mut master_key = read_master_key(&cli)?;

    // Defaults mirror the browser UI: requirements enabled unless explicitly disabled.
    let require_digit = if cli.no_require_digit {
        false
    } else if cli.require_digit {
        true
    } else {
        true
    };

    let require_punct = if cli.no_require_punct {
        false
    } else if cli.require_punct {
        true
    } else {
        true
    };

    let require_mixed_case = if cli.no_require_mixed_case {
        false
    } else if cli.require_mixed_case {
        true
    } else {
        true
    };

    let mut out = match cli.algo {
        Algo::V1 => v1::generate_hashword(
            &cli.site,
            &master_key,
            cli.len,
            require_digit,
            require_punct,
            require_mixed_case,
            cli.restrict_special,
            cli.digits_only,
        ),
        Algo::V2 => v2::generate_hashword(
            &cli.site,
            &master_key,
            cli.len,
            require_digit,
            require_punct,
            require_mixed_case,
            cli.restrict_special,
            cli.digits_only,
            cli.pbkdf2_iters,
        )?,
    };

    if cli.hint {
        let hint = match cli.algo {
            Algo::V1 => v1::generate_hashword(
                &master_key,
                &master_key,
                2,
                true,
                false,
                true,
                false,
                false,
            ),
            Algo::V2 => v2::generate_hashword(
                "passhash-ng:hint",
                &master_key,
                2,
                true,
                false,
                true,
                true,
                false,
                cli.pbkdf2_iters,
            )?,
        };
        eprintln!("hint: {hint}");
    }

    if cli.no_newline {
        print!("{out}");
    } else {
        println!("{out}");
    }

    // Best-effort zeroization
    out.zeroize();
    master_key.zeroize();

    Ok(())
}
