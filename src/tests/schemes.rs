//! The schemes: that a hash is read for what it is, that a password is checked
//! the way everybody else checks it, and that what is made here checks.

use super::*;

fn value<'a>(id: &'a Identified, key: &str) -> &'a str {
    id.settings.iter().find(|s| s.key == key).map(|s| s.value.as_str()).unwrap_or_else(|| panic!("no {key} in {id:?}"))
}

/// The point of the module's checking: a hash made by the system's `crypt`, by
/// OpenSSL or by Python checks here, with the right password and not another.
#[test]
fn hashes_made_elsewhere_check_here() {
    for (scheme, stored) in REFERENCE {
        assert_eq!(identify(stored).map(|i| i.scheme), Some(scheme), "{stored}");
        assert_eq!(verify(stored, PASSWORD), Ok(true), "{stored}");
        assert_eq!(verify(stored, "correct horsf"), Ok(false), "{stored}");
        assert_eq!(verify(stored, ""), Ok(false), "{stored}");
    }
    assert_eq!(verify(ARGON2I, "password"), Ok(true));
    assert_eq!(verify(ARGON2I, "Password"), Ok(false));
}

/// NTLM of "password" is one of the best-known hashes there is.
#[test]
fn ntlm_is_md4_of_the_password_as_utf16() {
    assert_eq!(ntlm("password"), "8846f7eaee8fb117ad06bdd830b7586c");
    // The empty password's, which every Windows administrator has seen.
    assert_eq!(ntlm(""), "31d6cfe0d16ae931b73c59d7e0c089c0");
    assert_eq!(verify("8846F7EAEE8FB117AD06BDD830B7586C", "password"), Ok(true));
    assert_eq!(verify("8846f7eaee8fb117ad06bdd830b7586c", "passwore"), Ok(false));
    let id = identify("8846f7eaee8fb117ad06bdd830b7586c").unwrap();
    assert!(id.ambiguous, "32 hex digits could be a plain MD5, and that is said");
    assert_eq!(id.scheme.standing(), Standing::Weak);
}

#[test]
fn a_hash_says_which_scheme_and_with_what_settings() {
    let id = identify(ARGON2I).unwrap();
    assert_eq!((id.scheme, id.format.as_str()), (Scheme::Argon2i, "PHC"));
    assert_eq!(value(&id, "setting.memory"), "64 MiB");
    assert_eq!(value(&id, "setting.passes"), "2");
    assert_eq!(value(&id, "setting.lanes"), "4");
    assert_eq!(value(&id, "setting.version"), "1.3");
    assert_eq!(value(&id, "setting.salt"), "8 B");
    assert_eq!(value(&id, "setting.hash"), "24 B");

    let id = identify(REFERENCE[1].1).unwrap();
    assert_eq!((id.scheme, id.format.as_str()), (Scheme::Bcrypt, "$2b$"));
    assert_eq!(value(&id, "setting.cost"), "10 (2^10)");

    let id = identify(REFERENCE[0].1).unwrap();
    assert_eq!(id.scheme, Scheme::Yescrypt);
    // `j9T` is what Linux distributions write: N = 4096, r = 32 — 16 MiB.
    assert_eq!(value(&id, "setting.cost"), "N = 4096");
    assert_eq!(value(&id, "setting.memory"), "16 MiB");

    // No `rounds=` means the default five thousand, and it is said.
    assert_eq!(value(&identify(REFERENCE[2].1).unwrap(), "setting.rounds"), "5000");
    let id = identify("$6$rounds=656000$saltstring$xxxx").unwrap();
    assert_eq!(value(&id, "setting.rounds"), "656000");
    assert_eq!(value(&id, "setting.salt_chars"), "10");

    let id = identify(REFERENCE[6].1).unwrap();
    assert_eq!((id.scheme, id.format.as_str()), (Scheme::Pbkdf2Sha256, "Django"));
    assert_eq!(value(&id, "setting.iterations"), "1000");
    assert_eq!(identify(REFERENCE[8].1).unwrap().format, "passlib");

    let id = identify("$scrypt$ln=17,r=8,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA").unwrap();
    assert_eq!(id.scheme, Scheme::Scrypt);
    assert_eq!(value(&id, "setting.cost"), "2^17");
    assert_eq!(value(&id, "setting.memory"), "128 MiB");
}

/// Around a hash there is often whitespace — a trailing newline off a file, a
/// space off a selection — and it is not part of it.
#[test]
fn whitespace_around_a_hash_is_not_part_of_it() {
    let padded = format!("  {}\n", REFERENCE[1].1);
    assert_eq!(identify(&padded).map(|i| i.scheme), Some(Scheme::Bcrypt));
    assert_eq!(verify(&padded, PASSWORD), Ok(true));
}

#[test]
fn what_is_not_a_known_hash_is_not_guessed_at() {
    for stored in [
        "",
        "hello",
        "$",
        "$9$unknown$scheme",
        // The right prefix and the wrong shape.
        "$2b$10$tooshort",
        "$2b$1$abcdefghijklmnopqrstuu23JPZtHcGhwXSF41f93o/7vBdDut3Xu",
        "$argon2id$v=19$m=65536,t=2$c29tZXNhbHQ$aGFzaA",
        "$6$",
        "pbkdf2_md5$1000$salt$hash",
        // Hex of another length: a file's hash, not a password's.
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ] {
        assert_eq!(identify(stored), None, "{stored:?}");
        assert_eq!(verify(stored, "x"), Err(Refusal::Unknown), "{stored:?}");
    }
}

/// A stored hash is input like any other, and `m=4294967295` is a way to ask
/// for four terabytes. It is read, said to be too much, and not run.
#[test]
fn settings_that_ask_too_much_are_read_and_not_run() {
    for stored in [
        "$argon2id$v=19$m=4294967295,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        "$argon2id$v=19$m=65536,t=4000000,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        "$2b$31$abcdefghijklmnopqrstuu23JPZtHcGhwXSF41f93o/7vBdDut3Xu",
        "$scrypt$ln=30,r=8,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
        "$scrypt$ln=63,r=4294967295,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
        "pbkdf2_sha256$4000000000$salt$R4QBVbS5LrYT+7k7yZdb/BCWh44tPNnBNFb1dGT3dG4=",
        "$6$rounds=999999999$saltstring$xxxx",
    ] {
        let id = identify(stored).unwrap_or_else(|| panic!("{stored} is still read"));
        assert!(id.too_costly.is_some(), "{stored}");
        let started = std::time::Instant::now();
        assert!(matches!(verify(stored, "x"), Err(Refusal::TooCostly(_))), "{stored}");
        assert!(started.elapsed().as_millis() < 500, "{stored} was run");
    }
}

/// Some formats are read and not checked, and that is said — never answered
/// with "does not match".
#[test]
fn a_format_that_is_only_read_is_said_to_be() {
    let id = identify("$7$C6..../....SodiumChloride$kBGj9fHznVYFQMEn/qDCfrDevf9YDtcDdKvEqHJLV8D").unwrap();
    assert_eq!(id.scheme, Scheme::Scrypt);
    assert!(!id.checkable);
    assert_eq!(verify("$7$C6..../....SodiumChloride$kBGj9fHznVYFQMEn/qDCfrDevf9YDtcDdKvEqHJLV8D", "pleaseletmein"), Err(Refusal::ReadOnly(Scheme::Scrypt)));
    let sha1 = "pbkdf2_sha1$1000$salt$0U8yLVYh2zo7Ao4mCDzC1Tj6Sx8=";
    assert_eq!(verify(sha1, "x"), Err(Refusal::ReadOnly(Scheme::Pbkdf2Sha1)));
}

/// What names a scheme and is not a hash of it is not "wrong password".
#[test]
fn a_broken_hash_is_not_a_wrong_password() {
    let broken = "$argon2id$v=19$m=65536,t=2,p=1$!!!notbase64!!!$RdescudvJCsgt3ub+b+dWRWJTmaaJObG";
    assert!(matches!(verify(broken, "x"), Err(Refusal::Malformed(_))), "{:?}", verify(broken, "x"));
}

/// What is made here checks here, is read back with the settings asked for,
/// and is different every time: the salt is new.
#[test]
fn what_is_made_checks_and_is_salted_afresh() {
    for scheme in Scheme::MAKEABLE {
        let first = make(scheme, PASSWORD, quick(scheme)).unwrap_or_else(|e| panic!("{scheme:?}: {e}"));
        let second = make(scheme, PASSWORD, quick(scheme)).unwrap();
        assert_ne!(first, second, "{scheme:?}: the same hash twice means the same salt twice");
        let id = identify(&first).unwrap_or_else(|| panic!("{scheme:?} made {first}, which is not read"));
        assert_eq!(id.scheme, scheme, "{first}");
        assert!(id.checkable && id.too_costly.is_none(), "{first}");
        assert_eq!(verify(&first, PASSWORD), Ok(true), "{first}");
        assert_eq!(verify(&first, "another"), Ok(false), "{first}");
        assert_eq!(verify(&second, PASSWORD), Ok(true), "{second}");
    }
    let argon = make(Scheme::Argon2id, PASSWORD, quick(Scheme::Argon2id)).unwrap();
    assert!(argon.starts_with("$argon2id$v=19$m=8192,t=1,p=1$"), "{argon}");
    assert!(make(Scheme::Bcrypt, PASSWORD, quick(Scheme::Bcrypt)).unwrap().starts_with("$2b$04$"));
    assert!(make(Scheme::Sha512Crypt, PASSWORD, quick(Scheme::Sha512Crypt)).unwrap().starts_with("$6$rounds=1000$"));
}

/// A password that is not ASCII is hashed as its UTF-8, here as everywhere.
#[test]
fn a_password_in_any_alphabet_is_checked() {
    let password = "пароль-Ї-密码";
    for scheme in [Scheme::Argon2id, Scheme::Bcrypt, Scheme::Sha512Crypt] {
        let stored = make(scheme, password, quick(scheme)).unwrap();
        assert_eq!(verify(&stored, password), Ok(true), "{scheme:?}");
        assert_eq!(verify(&stored, "пароль-І-密码"), Ok(false), "{scheme:?}");
    }
}

#[test]
fn a_setting_out_of_range_is_refused_with_its_range() {
    let mut r = quick(Scheme::Bcrypt);
    r.cost = 31;
    let e = make(Scheme::Bcrypt, PASSWORD, r).unwrap_err();
    assert!(e.contains("31") && e.contains("16"), "{e}");
    let mut r = quick(Scheme::Argon2id);
    r.memory_mib = 1;
    assert!(make(Scheme::Argon2id, PASSWORD, r).is_err());
    r.memory_mib = 4_000_000;
    assert!(make(Scheme::Argon2id, PASSWORD, r).is_err());
    // Nothing dated or weak is made, however readily it is read.
    for scheme in [Scheme::Md5Crypt, Scheme::Ntlm, Scheme::Sha256Crypt, Scheme::Pbkdf2Sha1] {
        assert!(make(scheme, PASSWORD, quick(scheme)).is_err(), "{scheme:?}");
        assert!(!Scheme::MAKEABLE.contains(&scheme));
    }
}

/// What is recommended is within what is allowed, and is what is made by
/// default — checked for the cheap ones; Argon2id at its real settings too.
#[test]
fn the_recommended_settings_are_usable() {
    let stored = make(Scheme::Argon2id, PASSWORD, Recipe::usual(Scheme::Argon2id)).unwrap();
    assert!(stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{stored}");
    assert_eq!(verify(&stored, PASSWORD), Ok(true));
    assert_eq!(Recipe::usual(Scheme::Bcrypt).cost, 12);
    assert_eq!(Recipe::usual(Scheme::Scrypt).cost, 17);
    assert_eq!(Recipe::usual(Scheme::Pbkdf2Sha256).rounds, 600_000);
}

#[test]
fn a_scheme_is_known_however_its_name_is_written() {
    for scheme in Scheme::ALL {
        assert_eq!(Scheme::parse(scheme.key()), Some(scheme));
        assert_eq!(Scheme::parse(scheme.label()), Some(scheme));
    }
    assert_eq!(Scheme::parse("Argon2"), Some(Scheme::Argon2id));
    assert_eq!(Scheme::parse("PBKDF2-SHA256"), Some(Scheme::Pbkdf2Sha256));
    assert_eq!(Scheme::parse("sha-512 crypt"), Some(Scheme::Sha512Crypt));
    assert_eq!(Scheme::parse("rot13"), None);
}

/// For checking the other way round: prints hashes made here, for the system's
/// own `crypt` to verify. `cargo test show_made -- --ignored --nocapture`
#[test]
#[ignore = "prints hashes made here, to be checked by another tool"]
fn show_made() {
    for scheme in [Scheme::Bcrypt, Scheme::Sha512Crypt, Scheme::Yescrypt] {
        println!("MADE {}", make(scheme, PASSWORD, quick(scheme)).unwrap());
    }
}
