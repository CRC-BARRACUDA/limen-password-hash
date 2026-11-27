//! What other modules get: the same answers, as data.

use super::*;
use crate::api;

#[test]
fn a_hash_is_described_as_data() {
    let d = api::describe(&json!({ "hash": ARGON2I })).unwrap();
    assert_eq!(d["known"], true);
    assert_eq!(d["scheme"], "argon2i");
    assert_eq!(d["standing"], "good");
    assert_eq!(d["settings"]["memory"], "64 MiB");
    assert_eq!(d["can_verify"], true);

    // "What is this" has an answer even when the answer is "nothing known".
    assert_eq!(api::describe(&json!({ "hash": "hello" })).unwrap(), json!({ "known": false }));
    assert_eq!(api::describe(&json!({})).unwrap_err().code, rpc::INVALID_PARAMS);

    let weak = api::describe(&json!({ "hash": "8846f7eaee8fb117ad06bdd830b7586c" })).unwrap();
    assert_eq!((weak["scheme"].as_str(), weak["standing"].as_str(), weak["ambiguous"].as_bool()), (Some("ntlm"), Some("weak"), Some(true)));
}

#[test]
fn verify_answers_yes_or_no() {
    for (scheme, stored) in REFERENCE {
        let yes = api::verify(&json!({ "hash": stored, "password": PASSWORD })).unwrap();
        assert_eq!(yes["match"], true, "{stored}");
        assert_eq!(yes["scheme"], scheme.key());
        let no = api::verify(&json!({ "hash": stored, "password": "wrong" })).unwrap();
        assert_eq!(no["match"], false, "{stored}");
    }
}

/// "Could not check" is an error and never a `false`: a caller that reads
/// `match: false` locks somebody out.
#[test]
fn what_could_not_be_checked_is_an_error_not_a_no() {
    let unknown = api::verify(&json!({ "hash": "hello", "password": "x" })).unwrap_err();
    assert_eq!(unknown.code, rpc::INVALID_PARAMS);
    let costly = api::verify(&json!({ "hash": "$2b$31$abcdefghijklmnopqrstuu23JPZtHcGhwXSF41f93o/7vBdDut3Xu", "password": "x" })).unwrap_err();
    assert_eq!(costly.code, rpc::MODULE_ERROR);
    let read_only = api::verify(&json!({ "hash": "pbkdf2_sha1$1000$salt$0U8yLVYh2zo7Ao4mCDzC1Tj6Sx8=", "password": "x" })).unwrap_err();
    assert_eq!(read_only.code, rpc::MODULE_ERROR);
    assert_eq!(api::verify(&json!({ "hash": ARGON2I })).unwrap_err().code, rpc::INVALID_PARAMS);
    assert_eq!(api::verify(&json!({ "password": "x" })).unwrap_err().code, rpc::INVALID_PARAMS);
}

#[test]
fn a_hash_is_made_with_the_scheme_and_settings_asked_for() {
    let made = api::hash(&json!({ "password": PASSWORD, "scheme": "bcrypt", "cost": 4 })).unwrap();
    assert_eq!(made["scheme"], "bcrypt");
    let stored = made["hash"].as_str().unwrap();
    assert!(stored.starts_with("$2b$04$"), "{stored}");
    assert_eq!(api::verify(&json!({ "hash": stored, "password": PASSWORD })).unwrap()["match"], true);

    // Argon2id unless another is named.
    let made = api::hash(&json!({ "password": PASSWORD, "memory_mib": 8, "passes": 1 })).unwrap();
    assert_eq!(made["scheme"], "argon2id");
    assert!(made["hash"].as_str().unwrap().starts_with("$argon2id$v=19$m=8192,t=1,p=1$"));

    for (params, word) in [
        (json!({}), "password"),
        (json!({ "password": "" }), "password"),
        (json!({ "password": "x", "scheme": "md5crypt" }), "md5crypt"),
        (json!({ "password": "x", "scheme": "bcrypt", "cost": 99 }), "99"),
        (json!({ "password": "x", "scheme": "bcrypt", "cost": "four" }), "cost"),
    ] {
        let e = api::hash(&params).unwrap_err();
        assert_eq!(e.code, rpc::INVALID_PARAMS, "{params}");
        assert!(e.message.contains(word), "{params}: {}", e.message);
    }
}

#[test]
fn the_module_says_which_schemes_it_has() {
    let listed = api::schemes();
    let all = listed["schemes"].as_array().unwrap();
    assert_eq!(all.len(), Scheme::ALL.len());
    let makeable: Vec<&str> = all.iter().filter(|s| s["can_make"] == true).map(|s| s["name"].as_str().unwrap()).collect();
    assert_eq!(makeable, ["argon2id", "scrypt", "yescrypt", "bcrypt", "pbkdf2_sha256", "sha512crypt"]);
    let ntlm = all.iter().find(|s| s["name"] == "ntlm").unwrap();
    assert_eq!((ntlm["standing"].as_str(), ntlm["can_make"].as_bool()), (Some("weak"), Some(false)));
}
