//! What other modules ask for: the same answers as data, with no screen.
//!
//! ```text
//!   schemes                         -> which schemes there are
//!   describe {hash}                 -> what a stored hash says about itself
//!   verify   {hash, password}       -> whether the password is that hash's
//!   hash     {password, scheme?, …} -> a new hash, with a fresh salt
//! ```
//!
//! A password that arrives here is used and dropped: it is not kept, and not
//! written to the log.

use crate::*;

fn invalid(message: impl Into<String>) -> RpcError {
    RpcError::new(rpc::INVALID_PARAMS, message)
}

fn str_of<'a>(params: &'a Value, key: &str) -> Option<&'a str> {
    params.get(key).and_then(Value::as_str)
}

pub(crate) fn schemes() -> Value {
    json!({
        "schemes": Scheme::ALL.iter().map(|s| json!({
            "name": s.key(),
            "label": s.label(),
            "standing": s.standing().word(),
            "can_make": Scheme::MAKEABLE.contains(s),
        })).collect::<Vec<_>>(),
    })
}

/// A hash, read, as data. The settings keep their catalogue keys' last word as
/// names (`memory`, `iterations`, …) and their values as text.
fn described(id: &Identified) -> Value {
    let mut settings = json!({});
    for s in &id.settings {
        settings[s.key.trim_start_matches("setting.")] = json!(s.value);
    }
    json!({
        "known": true,
        "scheme": id.scheme.key(),
        "label": id.scheme.label(),
        "standing": id.scheme.standing().word(),
        "format": id.format,
        "settings": settings,
        "can_verify": id.checkable && id.too_costly.is_none(),
        "too_costly": id.too_costly,
        "ambiguous": id.ambiguous,
    })
}

/// What a stored hash says about itself. `{"known": false}` when it is none of
/// the formats known here — an answer, not an error: "what is this" was asked.
pub(crate) fn describe(params: &Value) -> Result<Value, RpcError> {
    let hash = str_of(params, "hash").filter(|h| !h.trim().is_empty()).ok_or_else(|| invalid("`hash` is the stored hash to read"))?;
    Ok(match identify(hash) {
        Some(id) => described(&id),
        None => json!({ "known": false }),
    })
}

/// Whether `password` is the one `hash` was made from.
///
/// `match` is `true` or `false` when it was checked. When it could not be —
/// an unknown format, one that is only read, settings that will not be run —
/// that is an error saying which, never a `false`: "could not check" must not
/// be mistaken for "wrong password".
pub(crate) fn verify(params: &Value) -> Result<Value, RpcError> {
    let hash = str_of(params, "hash").filter(|h| !h.trim().is_empty()).ok_or_else(|| invalid("`hash` is the stored hash to check against"))?;
    let password = str_of(params, "password").ok_or_else(|| invalid("`password` is the password to check"))?;
    match crate::scheme::verify(hash, password) {
        Ok(matched) => {
            let id = identify(hash).expect("what was verified was identified");
            Ok(json!({ "match": matched, "scheme": id.scheme.key(), "standing": id.scheme.standing().word() }))
        }
        Err(Refusal::Unknown) => Err(invalid("`hash` is not in a format this module knows")),
        Err(Refusal::ReadOnly(scheme)) => {
            Err(RpcError::new(rpc::MODULE_ERROR, format!("{} in this format is read here, and not checked", scheme.label())))
        }
        Err(Refusal::TooCostly(why)) => {
            Err(RpcError::new(rpc::MODULE_ERROR, format!("the hash's settings ask for more than will be run: {why}")))
        }
        Err(Refusal::Malformed(why)) => Err(invalid(format!("`hash` is not a well-formed hash of its scheme: {why}"))),
    }
}

/// A new hash of `password`, with a fresh random salt.
///
/// `scheme` is Argon2id unless another is named. The settings — `memory_mib`,
/// `passes`, `lanes`, `cost`, `rounds` — are the recommended ones unless given;
/// only those the scheme has are read.
pub(crate) fn hash(params: &Value) -> Result<Value, RpcError> {
    let password = str_of(params, "password").filter(|p| !p.is_empty()).ok_or_else(|| invalid("`password` is the password to hash"))?;
    let scheme = match str_of(params, "scheme") {
        None => Scheme::Argon2id,
        Some(name) => Scheme::parse(name).filter(|s| Scheme::MAKEABLE.contains(s)).ok_or_else(|| {
            invalid(format!(
                "no scheme \"{name}\" to make a hash with: there are {}",
                Scheme::MAKEABLE.iter().map(|s| s.key()).collect::<Vec<_>>().join(", ")
            ))
        })?,
    };
    let mut recipe = Recipe::usual(scheme);
    for (key, into) in [
        ("memory_mib", &mut recipe.memory_mib),
        ("passes", &mut recipe.passes),
        ("lanes", &mut recipe.lanes),
        ("cost", &mut recipe.cost),
        ("rounds", &mut recipe.rounds),
    ] {
        if let Some(value) = params.get(key) {
            *into = value.as_u64().and_then(|v| u32::try_from(v).ok()).ok_or_else(|| invalid(format!("`{key}` is a whole number")))?;
        }
    }
    let made = make(scheme, password, recipe).map_err(|e| invalid(format!("a setting is out of range — {e}")))?;
    Ok(json!({ "hash": made, "scheme": scheme.key() }))
}
