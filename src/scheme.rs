//! The schemes: which there are, how a stored hash says which it is and with
//! what settings, and how a password is checked against one or made into one.
//!
//! A stored password hash is a sentence, not a number. It names its scheme,
//! carries the settings it was made with and the salt, and ends with the hash:
//!
//! ```text
//!   $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
//!   $2b$12$<salt and hash, 53 characters>
//!   $6$rounds=5000$<salt>$<hash>
//! ```
//!
//! Reading that sentence needs no password and takes no time; that is
//! [`identify`]. Checking a password means running the scheme again with the
//! same salt and settings, which is as slow as the settings say; that is
//! [`verify`].

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::Engine as _;
use rand_core::{OsRng, RngCore};

/// A way of storing a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scheme {
    Argon2id,
    Argon2i,
    Argon2d,
    Scrypt,
    Bcrypt,
    Yescrypt,
    Pbkdf2Sha256,
    Pbkdf2Sha512,
    Pbkdf2Sha1,
    Sha512Crypt,
    Sha256Crypt,
    Md5Crypt,
    Ntlm,
}

/// How far a scheme can be trusted with a password today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Built for this, and costs an attacker memory or real time per guess.
    Good,
    /// Sound, but cheap to attack on graphics cards unless its count is high.
    Acceptable,
    /// Not broken; no longer what anybody should choose.
    Dated,
    /// Fast to guess against. A password stored this way is not protected.
    Weak,
}

impl Standing {
    pub(crate) fn key(self) -> &'static str {
        match self {
            Standing::Good => "standing.good",
            Standing::Acceptable => "standing.acceptable",
            Standing::Dated => "standing.dated",
            Standing::Weak => "standing.weak",
        }
    }

    /// The same, as one word for other modules.
    pub(crate) fn word(self) -> &'static str {
        self.key().trim_start_matches("standing.")
    }
}

impl Scheme {
    /// Every scheme this module can read, strongest families first.
    pub(crate) const ALL: [Scheme; 13] = [
        Scheme::Argon2id,
        Scheme::Argon2i,
        Scheme::Argon2d,
        Scheme::Scrypt,
        Scheme::Yescrypt,
        Scheme::Bcrypt,
        Scheme::Pbkdf2Sha256,
        Scheme::Pbkdf2Sha512,
        Scheme::Pbkdf2Sha1,
        Scheme::Sha512Crypt,
        Scheme::Sha256Crypt,
        Scheme::Md5Crypt,
        Scheme::Ntlm,
    ];

    /// The ones a new hash can be made with: nothing dated is offered for
    /// making, however readily it is read.
    pub(crate) const MAKEABLE: [Scheme; 6] = [
        Scheme::Argon2id,
        Scheme::Scrypt,
        Scheme::Yescrypt,
        Scheme::Bcrypt,
        Scheme::Pbkdf2Sha256,
        Scheme::Sha512Crypt,
    ];

    /// The name other modules use.
    pub(crate) fn key(self) -> &'static str {
        match self {
            Scheme::Argon2id => "argon2id",
            Scheme::Argon2i => "argon2i",
            Scheme::Argon2d => "argon2d",
            Scheme::Scrypt => "scrypt",
            Scheme::Bcrypt => "bcrypt",
            Scheme::Yescrypt => "yescrypt",
            Scheme::Pbkdf2Sha256 => "pbkdf2_sha256",
            Scheme::Pbkdf2Sha512 => "pbkdf2_sha512",
            Scheme::Pbkdf2Sha1 => "pbkdf2_sha1",
            Scheme::Sha512Crypt => "sha512crypt",
            Scheme::Sha256Crypt => "sha256crypt",
            Scheme::Md5Crypt => "md5crypt",
            Scheme::Ntlm => "ntlm",
        }
    }

    /// The name as it is written for people.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Scheme::Argon2id => "Argon2id",
            Scheme::Argon2i => "Argon2i",
            Scheme::Argon2d => "Argon2d",
            Scheme::Scrypt => "scrypt",
            Scheme::Bcrypt => "bcrypt",
            Scheme::Yescrypt => "yescrypt",
            Scheme::Pbkdf2Sha256 => "PBKDF2-SHA256",
            Scheme::Pbkdf2Sha512 => "PBKDF2-SHA512",
            Scheme::Pbkdf2Sha1 => "PBKDF2-SHA1",
            Scheme::Sha512Crypt => "SHA-512 crypt",
            Scheme::Sha256Crypt => "SHA-256 crypt",
            Scheme::Md5Crypt => "MD5 crypt",
            Scheme::Ntlm => "NTLM",
        }
    }

    pub(crate) fn standing(self) -> Standing {
        match self {
            Scheme::Argon2id | Scheme::Argon2i | Scheme::Argon2d | Scheme::Scrypt | Scheme::Yescrypt | Scheme::Bcrypt => {
                Standing::Good
            }
            Scheme::Pbkdf2Sha256 | Scheme::Pbkdf2Sha512 => Standing::Acceptable,
            Scheme::Pbkdf2Sha1 | Scheme::Sha512Crypt | Scheme::Sha256Crypt => Standing::Dated,
            Scheme::Md5Crypt | Scheme::Ntlm => Standing::Weak,
        }
    }

    /// A scheme by any of the ways its name is written.
    pub(crate) fn parse(name: &str) -> Option<Scheme> {
        let plain = |s: &str| -> String {
            s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase()
        };
        let asked = plain(name);
        let asked = match asked.as_str() {
            "argon2" => "argon2id",
            "pbkdf2" => "pbkdf2sha256",
            "sha512" | "crypt6" => "sha512crypt",
            "sha256" | "crypt5" => "sha256crypt",
            other => other,
        };
        Scheme::ALL.into_iter().find(|s| plain(s.key()) == asked || plain(s.label()) == asked)
    }
}

/// One setting read out of a stored hash: which it is (a catalogue key) and
/// its value, already as a person would read it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Setting {
    pub key: &'static str,
    pub value: String,
}

/// What a stored hash says about itself.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Identified {
    pub scheme: Scheme,
    /// How it is written: the prefix or the framework whose format it is.
    pub format: String,
    pub settings: Vec<Setting>,
    /// Whether this module can check a password against it — some formats are
    /// only read.
    pub checkable: bool,
    /// Why it will not be run even though it could be: settings that would
    /// take more memory or time than a screen should be made to wait for.
    pub too_costly: Option<String>,
    /// A 32-digit hex string says nothing about how it was made: it is taken
    /// for NTLM, and could as well be a plain MD5.
    pub ambiguous: bool,
}

// What will be run on request. A stored hash is input like any other, and
// "m=4294967295" is a way to ask for four terabytes; nothing past these is run.
const MAX_MEMORY_KIB: u64 = 1024 * 1024; // 1 GiB
const MAX_ARGON2_PASSES: u64 = 64;
const MAX_BCRYPT_COST: u64 = 16;
const MAX_PBKDF2_ROUNDS: u64 = 20_000_000;
const MAX_CRYPT_ROUNDS: u64 = 5_000_000;

fn setting(key: &'static str, value: impl Into<String>) -> Setting {
    Setting { key, value: value.into() }
}

/// Memory as it is said: `19 MiB`, `64 MiB`, `1.5 GiB`.
pub(crate) fn memory_text(kib: u64) -> String {
    if kib >= 1024 * 1024 {
        format!("{:.1} GiB", kib as f64 / (1024.0 * 1024.0))
    } else if kib >= 1024 {
        let mib = kib as f64 / 1024.0;
        if mib.fract() == 0.0 { format!("{mib:.0} MiB") } else { format!("{mib:.1} MiB") }
    } else {
        format!("{kib} KiB")
    }
}

/// How many bytes unpadded base64 of this many characters decodes to.
fn b64_len(chars: usize) -> usize {
    chars * 3 / 4
}

fn bytes_text(n: usize) -> String {
    format!("{n} B")
}

/// `m=19456,t=2,p=1` as a lookup.
fn pairs(field: &str) -> impl Fn(&str) -> Option<u64> + '_ {
    move |name| {
        field.split(',').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (k == name).then(|| v.parse().ok()).flatten()
        })
    }
}

/// Read what a stored hash says about itself. `None` when it is none of the
/// formats this module knows — which is not the same as "not a password hash".
pub(crate) fn identify(stored: &str) -> Option<Identified> {
    let stored = stored.trim();
    let mut out = Identified {
        scheme: Scheme::Ntlm,
        format: String::new(),
        settings: Vec::new(),
        checkable: true,
        too_costly: None,
        ambiguous: false,
    };
    let costly = |what: String| Some(what);

    // Django writes PBKDF2 without a leading `$`.
    if let Some(rest) = stored.strip_prefix("pbkdf2_") {
        let parts: Vec<&str> = rest.split('$').collect();
        let [digest, rounds, salt, hash] = parts[..] else { return None };
        out.scheme = match digest {
            "sha256" => Scheme::Pbkdf2Sha256,
            "sha512" => Scheme::Pbkdf2Sha512,
            "sha1" => Scheme::Pbkdf2Sha1,
            _ => return None,
        };
        let rounds: u64 = rounds.parse().ok()?;
        out.format = "Django".into();
        out.settings = vec![
            setting("setting.iterations", rounds.to_string()),
            setting("setting.salt", bytes_text(salt.len())),
            setting("setting.hash", bytes_text(b64_len(hash.trim_end_matches('=').len()))),
        ];
        out.checkable = out.scheme != Scheme::Pbkdf2Sha1;
        if rounds > MAX_PBKDF2_ROUNDS {
            out.too_costly = costly(format!("{rounds} > {MAX_PBKDF2_ROUNDS}"));
        }
        return Some(out);
    }

    // Thirty-two hex digits and nothing else.
    if stored.len() == 32 && stored.chars().all(|c| c.is_ascii_hexdigit()) {
        out.scheme = Scheme::Ntlm;
        out.format = "hex".into();
        out.ambiguous = true;
        return Some(out);
    }

    let parts: Vec<&str> = stored.strip_prefix('$')?.split('$').collect();
    let id = *parts.first()?;
    match id {
        "argon2id" | "argon2i" | "argon2d" => {
            out.scheme = match id {
                "argon2id" => Scheme::Argon2id,
                "argon2i" => Scheme::Argon2i,
                _ => Scheme::Argon2d,
            };
            // The version field is optional: the first hashes had none.
            let (version, rest) = match parts.get(1) {
                Some(v) if v.starts_with("v=") => (v.trim_start_matches("v=").parse::<u64>().ok(), &parts[2..]),
                _ => (None, &parts[1..]),
            };
            let [params, salt, hash] = rest[..] else { return None };
            let get = pairs(params);
            let (m, t, p) = (get("m")?, get("t")?, get("p")?);
            out.format = "PHC".into();
            out.settings = vec![
                setting("setting.memory", memory_text(m)),
                setting("setting.passes", t.to_string()),
                setting("setting.lanes", p.to_string()),
                setting("setting.version", match version {
                    Some(19) => "1.3".to_string(),
                    Some(16) | None => "1.0".to_string(),
                    Some(other) => other.to_string(),
                }),
                setting("setting.salt", bytes_text(b64_len(salt.len()))),
                setting("setting.hash", bytes_text(b64_len(hash.len()))),
            ];
            if m > MAX_MEMORY_KIB {
                out.too_costly = costly(format!("{} > {}", memory_text(m), memory_text(MAX_MEMORY_KIB)));
            } else if t > MAX_ARGON2_PASSES {
                out.too_costly = costly(format!("{t} > {MAX_ARGON2_PASSES}"));
            }
        }
        "scrypt" => {
            let [_, params, salt, hash] = parts[..] else { return None };
            let get = pairs(params);
            let (ln, r, p) = (get("ln")?, get("r")?, get("p")?);
            out.scheme = Scheme::Scrypt;
            out.format = "PHC".into();
            // scrypt holds 128·r·N bytes.
            let kib = 1u64.checked_shl(ln as u32).and_then(|n| n.checked_mul(r)).map(|b| b / 8);
            out.settings = vec![
                setting("setting.cost", format!("2^{ln}")),
                setting("setting.block", r.to_string()),
                setting("setting.lanes", p.to_string()),
                setting("setting.memory", kib.map(memory_text).unwrap_or_else(|| "?".into())),
                setting("setting.salt", bytes_text(b64_len(salt.len()))),
                setting("setting.hash", bytes_text(b64_len(hash.len()))),
            ];
            if ln > 40 || kib.is_none_or(|k| k > MAX_MEMORY_KIB) {
                out.too_costly =
                    costly(format!("{} > {}", kib.map(memory_text).unwrap_or_else(|| "?".into()), memory_text(MAX_MEMORY_KIB)));
            }
        }
        "7" => {
            // scrypt as crypt(3) writes it. Read, not run.
            out.scheme = Scheme::Scrypt;
            out.format = "$7$".into();
            out.checkable = false;
        }
        "y" => {
            let [_, params, salt, hash] = parts[..] else { return None };
            let p: yescrypt::Params = params.parse().ok()?;
            out.scheme = Scheme::Yescrypt;
            out.format = "$y$".into();
            let kib = p.n().checked_mul(u64::from(p.r())).map(|b| b / 8);
            out.settings = vec![
                setting("setting.cost", format!("N = {}", p.n())),
                setting("setting.block", p.r().to_string()),
                setting("setting.lanes", p.p().to_string()),
                setting("setting.memory", kib.map(memory_text).unwrap_or_else(|| "?".into())),
                setting("setting.salt", bytes_text(b64_len(salt.len()))),
                setting("setting.hash", bytes_text(b64_len(hash.len()))),
            ];
            if kib.is_none_or(|k| k > MAX_MEMORY_KIB) {
                out.too_costly =
                    costly(format!("{} > {}", kib.map(memory_text).unwrap_or_else(|| "?".into()), memory_text(MAX_MEMORY_KIB)));
            }
        }
        "2a" | "2b" | "2x" | "2y" => {
            let [_, cost, rest] = parts[..] else { return None };
            // Twenty-two characters of salt and thirty-one of hash, run together.
            if cost.len() != 2 || rest.len() != 53 {
                return None;
            }
            let cost: u64 = cost.parse().ok()?;
            out.scheme = Scheme::Bcrypt;
            out.format = format!("${id}$");
            out.settings = vec![
                setting("setting.cost", format!("{cost} (2^{cost})")),
                setting("setting.salt", bytes_text(16)),
                setting("setting.hash", bytes_text(23)),
            ];
            if cost > MAX_BCRYPT_COST {
                out.too_costly = costly(format!("{cost} > {MAX_BCRYPT_COST}"));
            }
        }
        "pbkdf2-sha256" | "pbkdf2-sha512" | "pbkdf2" => {
            let [_, params, salt, hash] = parts[..] else { return None };
            out.scheme = match id {
                "pbkdf2-sha256" => Scheme::Pbkdf2Sha256,
                "pbkdf2-sha512" => Scheme::Pbkdf2Sha512,
                _ => Scheme::Pbkdf2Sha1,
            };
            // Two writers of the same prefix: `i=600000,l=32` (PHC) and a bare
            // count (passlib).
            let (rounds, format) = match params.parse::<u64>() {
                Ok(rounds) => (rounds, "passlib"),
                Err(_) => (pairs(params)("i")?, "PHC"),
            };
            out.format = format.into();
            out.settings = vec![
                setting("setting.iterations", rounds.to_string()),
                setting("setting.salt", bytes_text(b64_len(salt.len()))),
                setting("setting.hash", bytes_text(b64_len(hash.len()))),
            ];
            out.checkable = out.scheme != Scheme::Pbkdf2Sha1;
            if rounds > MAX_PBKDF2_ROUNDS {
                out.too_costly = costly(format!("{rounds} > {MAX_PBKDF2_ROUNDS}"));
            }
        }
        "6" | "5" => {
            // `$6$salt$hash`, or `$6$rounds=N$salt$hash`.
            let (rounds, salt, hash) = match parts[..] {
                [_, r, salt, hash] if r.starts_with("rounds=") => {
                    (r.trim_start_matches("rounds=").parse::<u64>().ok()?, salt, hash)
                }
                [_, salt, hash] => (5000, salt, hash),
                _ => return None,
            };
            out.scheme = if id == "6" { Scheme::Sha512Crypt } else { Scheme::Sha256Crypt };
            out.format = format!("${id}$");
            out.settings = vec![
                setting("setting.rounds", rounds.to_string()),
                setting("setting.salt_chars", salt.len().to_string()),
                setting("setting.hash", bytes_text(if id == "6" { 64 } else { 32 })),
            ];
            let _ = hash;
            if rounds > MAX_CRYPT_ROUNDS {
                out.too_costly = costly(format!("{rounds} > {MAX_CRYPT_ROUNDS}"));
            }
        }
        "1" => {
            let [_, salt, _hash] = parts[..] else { return None };
            out.scheme = Scheme::Md5Crypt;
            out.format = "$1$".into();
            out.settings = vec![
                setting("setting.rounds", "1000"),
                setting("setting.salt_chars", salt.len().to_string()),
                setting("setting.hash", bytes_text(16)),
            ];
        }
        _ => return None,
    }
    Some(out)
}

/// Why a password could not be checked — as opposed to being checked and
/// found wrong, which is an answer.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Refusal {
    /// It is none of the formats this module knows.
    Unknown,
    /// It is read, and not run: a format this module cannot check.
    ReadOnly(Scheme),
    /// Its settings ask for more than will be run. The text says which.
    TooCostly(String),
    /// It names a scheme and is not a well-formed hash of it.
    Malformed(String),
}

/// PBKDF2 with the digest the scheme names.
fn pbkdf2_raw(scheme: Scheme, password: &[u8], salt: &[u8], rounds: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    match scheme {
        Scheme::Pbkdf2Sha512 => pbkdf2::pbkdf2_hmac::<sha2::Sha512>(password, salt, rounds, &mut out),
        _ => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, salt, rounds, &mut out),
    }
    out
}

/// Equal, in time that does not depend on where they first differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The NTLM hash of a password: MD4 of it as UTF-16, low byte first.
pub(crate) fn ntlm(password: &str) -> String {
    use md4::{Digest, Md4};
    let wide: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    Md4::digest(&wide).iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether `password` is the one `stored` was made from.
///
/// `Ok(false)` is an answer: it was checked, and it is not. `Err` is not one:
/// it could not be checked, and why.
pub(crate) fn verify(stored: &str, password: &str) -> Result<bool, Refusal> {
    let stored = stored.trim();
    let id = identify(stored).ok_or(Refusal::Unknown)?;
    if !id.checkable {
        return Err(Refusal::ReadOnly(id.scheme));
    }
    if let Some(why) = id.too_costly {
        return Err(Refusal::TooCostly(why));
    }
    let malformed = |e: &dyn std::fmt::Display| Refusal::Malformed(e.to_string());
    let pw = password.as_bytes();

    match id.scheme {
        Scheme::Argon2id | Scheme::Argon2i | Scheme::Argon2d => {
            let hash = PasswordHash::new(stored).map_err(|e| malformed(&e))?;
            answer(argon2::Argon2::default().verify_password(pw, &hash))
        }
        Scheme::Scrypt => {
            let hash = PasswordHash::new(stored).map_err(|e| malformed(&e))?;
            answer(scrypt::Scrypt.verify_password(pw, &hash))
        }
        Scheme::Pbkdf2Sha256 | Scheme::Pbkdf2Sha512 | Scheme::Pbkdf2Sha1 => match id.format.as_str() {
            "PHC" => {
                let hash = PasswordHash::new(stored).map_err(|e| malformed(&e))?;
                answer(pbkdf2::Pbkdf2.verify_password(pw, &hash))
            }
            // The two frameworks' own spellings, done by hand: same function,
            // different ways of writing the salt and the result down.
            format => {
                let parts: Vec<&str> = stored.trim_start_matches('$').split('$').collect();
                let [_, rounds, salt, hash] = parts[..] else { return Err(malformed(&"wrong number of fields")) };
                let rounds: u32 = rounds.parse().map_err(|e| malformed(&e))?;
                let (salt, expected) = if format == "Django" {
                    // The salt is used as the characters it is written in.
                    (salt.as_bytes().to_vec(), base64::engine::general_purpose::STANDARD.decode(hash).map_err(|e| malformed(&e))?)
                } else {
                    // passlib: base64 with `.` for `+`, and no padding.
                    let ab64 = |s: &str| {
                        base64::engine::general_purpose::STANDARD_NO_PAD.decode(s.replace('.', "+")).map_err(|e| malformed(&e))
                    };
                    (ab64(salt)?, ab64(hash)?)
                };
                Ok(same(&pbkdf2_raw(id.scheme, pw, &salt, rounds, expected.len()), &expected))
            }
        },
        Scheme::Yescrypt => {
            match yescrypt::PasswordVerifier::<str>::verify_password(&yescrypt::Yescrypt::default(), pw, stored) {
                Ok(()) => Ok(true),
                Err(yescrypt::password_hash::Error::PasswordInvalid) => Ok(false),
                Err(e) => Err(malformed(&e)),
            }
        }
        Scheme::Bcrypt | Scheme::Sha512Crypt | Scheme::Sha256Crypt | Scheme::Md5Crypt => {
            Ok(pwhash::unix::verify(password, stored))
        }
        Scheme::Ntlm => Ok(same(ntlm(password).as_bytes(), stored.to_ascii_lowercase().as_bytes())),
    }
}

/// A verifier's answer as ours: wrong password is an answer, anything else is
/// a hash that could not be run.
fn answer(result: Result<(), argon2::password_hash::Error>) -> Result<bool, Refusal> {
    match result {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(e) => Err(Refusal::Malformed(e.to_string())),
    }
}

/// The settings a new hash is made with. Only the ones its scheme has are
/// read; the rest are ignored.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Recipe {
    /// Argon2: memory, in mebibytes.
    pub memory_mib: u32,
    /// Argon2: passes over the memory.
    pub passes: u32,
    /// Argon2: lanes.
    pub lanes: u32,
    /// bcrypt: the cost, 2^n rounds. scrypt: N as a power of two.
    pub cost: u32,
    /// PBKDF2: iterations. SHA-512 crypt: rounds.
    pub rounds: u32,
}

impl Recipe {
    /// What is recommended today for each scheme — OWASP's figures, which are
    /// chosen to cost about the same per guess whichever scheme is picked.
    pub(crate) fn usual(scheme: Scheme) -> Recipe {
        Recipe {
            memory_mib: 19,
            passes: 2,
            lanes: 1,
            cost: match scheme {
                Scheme::Scrypt => 17,
                _ => 12,
            },
            rounds: match scheme {
                Scheme::Sha512Crypt => 656_000,
                _ => 600_000,
            },
        }
    }
}

/// A fresh hash of `password` by `scheme`, with a new random salt.
///
/// The error is in words: a setting out of range, said with its range.
pub(crate) fn make(scheme: Scheme, password: &str, recipe: Recipe) -> Result<String, String> {
    let pw = password.as_bytes();
    let said = |e: &dyn std::fmt::Display| e.to_string();
    let within = |name: &str, value: u64, low: u64, high: u64| {
        if (low..=high).contains(&value) { Ok(()) } else { Err(format!("{name}: {value} — {low}…{high}")) }
    };
    match scheme {
        Scheme::Argon2id => {
            within("memory (MiB)", u64::from(recipe.memory_mib), 8, MAX_MEMORY_KIB / 1024)?;
            within("passes", u64::from(recipe.passes), 1, MAX_ARGON2_PASSES)?;
            within("lanes", u64::from(recipe.lanes), 1, 16)?;
            let params = argon2::Params::new(recipe.memory_mib * 1024, recipe.passes, recipe.lanes, None).map_err(|e| said(&e))?;
            let hasher = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
            let salt = SaltString::generate(&mut OsRng);
            hasher.hash_password(pw, &salt).map(|h| h.to_string()).map_err(|e| said(&e))
        }
        Scheme::Scrypt => {
            within("cost (2^n)", u64::from(recipe.cost), 10, 20)?;
            let params = scrypt::Params::new(recipe.cost as u8, 8, 1, 32).map_err(|e| said(&e))?;
            let salt = SaltString::generate(&mut OsRng);
            scrypt::Scrypt
                .hash_password_customized(pw, None, None, params, &salt)
                .map(|h| h.to_string())
                .map_err(|e| said(&e))
        }
        Scheme::Pbkdf2Sha256 => {
            within("iterations", u64::from(recipe.rounds), 1000, MAX_PBKDF2_ROUNDS)?;
            let params = pbkdf2::Params { rounds: recipe.rounds, output_length: 32 };
            let salt = SaltString::generate(&mut OsRng);
            pbkdf2::Pbkdf2
                .hash_password_customized(pw, None, None, params, &salt)
                .map(|h| h.to_string())
                .map_err(|e| said(&e))
        }
        Scheme::Yescrypt => {
            use yescrypt::PasswordHasher as _;
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut salt);
            yescrypt::Yescrypt::default()
                .hash_password_with_salt(pw, &salt)
                .map(|h| h.as_str().to_string())
                .map_err(|e| said(&e))
        }
        Scheme::Bcrypt => {
            within("cost", u64::from(recipe.cost), 4, MAX_BCRYPT_COST)?;
            let setup = pwhash::bcrypt::BcryptSetup {
                salt: None,
                cost: Some(recipe.cost),
                variant: Some(pwhash::bcrypt::BcryptVariant::V2b),
            };
            pwhash::bcrypt::hash_with(setup, password).map_err(|e| said(&e))
        }
        Scheme::Sha512Crypt => {
            within("rounds", u64::from(recipe.rounds), 1000, MAX_CRYPT_ROUNDS)?;
            let setup = pwhash::HashSetup { salt: None, rounds: Some(recipe.rounds) };
            pwhash::sha512_crypt::hash_with(setup, password).map_err(|e| said(&e))
        }
        other => Err(format!("{} is read and checked here, and not made", other.label())),
    }
}
