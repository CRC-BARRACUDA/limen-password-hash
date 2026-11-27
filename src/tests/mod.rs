//! What the module is expected to do, in the language of what it is for.
//!
//! A cdylib has no rlib for an integration test to link against, so these live
//! inside the crate: one file per part, and what they share here.

use crate::*;

mod api;
mod i18n;
mod schemes;
mod views;

/// The password every reference hash below was made from.
pub(crate) const PASSWORD: &str = "correct horse";

/// Hashes of [`PASSWORD`] made by *other* implementations — the system's own
/// `crypt` (libxcrypt), OpenSSL, and Python's `hashlib` — so that checking them
/// here tests this module against the world rather than against itself.
pub(crate) const REFERENCE: [(Scheme, &str); 9] = [
    (Scheme::Yescrypt, "$y$j9T$LdJMENpBABJJ3hIHjB1Bi.$CbmXE/O/0bCHlsAzIaBSSe6Q31ZVeM4OxkjSOnAQ3C6"),
    (Scheme::Bcrypt, "$2b$10$abcdefghijklmnopqrstuu23JPZtHcGhwXSF41f93o/7vBdDut3Xu"),
    (
        Scheme::Sha512Crypt,
        "$6$saltstring$.r0X7ub5wGR2v4Xz7svCIozfnlorFh19V89t8KC9Umd81uGhFgsyTRNyzQDXDIm17fFcR9z3z7oBNdsyYBbtm/",
    ),
    (
        Scheme::Sha512Crypt,
        "$6$rounds=5000$saltstring$.r0X7ub5wGR2v4Xz7svCIozfnlorFh19V89t8KC9Umd81uGhFgsyTRNyzQDXDIm17fFcR9z3z7oBNdsyYBbtm/",
    ),
    (Scheme::Sha256Crypt, "$5$saltstring$vc6YOOogU4kWVvwga8e9zTFgKcy4tb5LaPxIiPJzqEC"),
    (Scheme::Md5Crypt, "$1$saltstri$CVtlMpOHug1.jDUbVpFvB1"),
    (Scheme::Pbkdf2Sha256, "pbkdf2_sha256$1000$somesalt1234$R4QBVbS5LrYT+7k7yZdb/BCWh44tPNnBNFb1dGT3dG4="),
    (
        Scheme::Pbkdf2Sha512,
        "pbkdf2_sha512$1000$somesalt1234$pX8+zZ8ZqdWA2JrgJ9ijkJggGV725AqK1g6iK2NqaK1bZ451u8vy+5h6iZ84D1HLbIqAA0wbzqLF+LOYqj9e7A==",
    ),
    (Scheme::Pbkdf2Sha256, "$pbkdf2-sha256$1000$AAECAwQFBgcICQoLDA0ODw$yRTMTwbMbo9G0VfjobWqerzuuxe7BETNTErBbKKumGQ"),
];

/// From the Argon2 reference implementation's own README: "password", salt
/// "somesalt".
pub(crate) const ARGON2I: &str = "$argon2i$v=19$m=65536,t=2,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG";

/// Settings low enough that a test is not a wait: these are not ones to use.
pub(crate) fn quick(scheme: Scheme) -> Recipe {
    Recipe {
        memory_mib: 8,
        passes: 1,
        lanes: 1,
        cost: if scheme == Scheme::Scrypt { 10 } else { 4 },
        rounds: 1000,
    }
}
