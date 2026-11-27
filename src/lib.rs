//! password-hash — how a stored password hash was made, whether a password is
//! the one it was made from, and new hashes to store.
//!
//! Three things, and nothing else:
//!
//! - **Identify** — read what a stored hash says about itself: its scheme, the
//!   settings it was made with, how far that scheme can be trusted today.
//!   Needs no password and takes no time.
//! - **Check** — run the scheme again with the hash's own salt and settings,
//!   and say whether the password given is the one.
//! - **Make** — a fresh hash of a password, with a new random salt.
//!
//! It does not guess. There is no list of passwords to try and no way to give
//! it one: checking takes one password, typed by whoever is asking.
//!
//! A password is a secret while it is here. It is never kept between calls,
//! never written to the log, and never put on the screen: the field that takes
//! it is masked, and is replaced by a fresh one once the password is used.
//!
//! ```text
//!   scheme    the schemes: reading, checking and making a hash
//!   handler   the module: its state, and which method goes where
//!   view      the screen
//!   api       the same answers as data, for other modules
//!   clipboard putting a hash where it can be pasted
//! ```
//!
//! Methods
//! -------
//!   ui        -> the screen
//!   task      -> identify, check or make was chosen: show its fields
//!   scheme    -> the scheme to make with was chosen: show its settings
//!   identify  -> read the hash in the form
//!   check     -> check the password in the form against the hash in it
//!   make      -> a new hash of the password in the form
//!   copy      -> the hash that was made, onto the clipboard
//!   clear     -> start over
//!   schemes   -> which schemes there are, as data
//!   describe  -> what a stored hash says about itself, as data
//!   verify    -> whether a password is a stored hash's, as data
//!   hash      -> a new hash of a password, as data

use std::sync::OnceLock;

mod api;
mod clipboard;
mod handler;
mod scheme;
mod view;

#[cfg(test)]
mod tests;

pub(crate) use handler::*;
pub(crate) use scheme::*;

pub(crate) use limen_sdk_rust::ui::{
    button, label, menu_item, notice, row, select, separator, step, table, text, window,
};
pub(crate) use limen_sdk_rust::{json, rpc, Catalog, Handler, Host, RpcError, Value};

use limen_sdk_rust::export_module;

pub(crate) fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| {
        Catalog::new(&[
            ("en", include_str!("../locales/en.toml")),
            ("uk", include_str!("../locales/uk.toml")),
        ])
    })
}

export_module!(PasswordHash);
