# limen-password-hash

How a stored password hash was made, whether a password is the one it was made
from, and new hashes to store.

Three things, and nothing else:

* **Identify** — read what a stored hash says about itself: its scheme, the
  settings it was made with, and how far that scheme can be trusted today.
  Needs no password and takes no time.
* **Check** — run the scheme again with the hash's own salt and settings, and
  say whether the password given is the one.
* **Make** — a fresh hash of a password, with a new random salt.

**It does not guess.** There is no word list and no way to give it one:
checking takes one password, typed by whoever is asking.

## A stored hash is a sentence

Not a number: it names its scheme, carries its settings and its salt, and ends
with the hash.

```
$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
$2b$12$<salt and hash, 53 characters>
$6$rounds=656000$<salt>$<hash>
```

That is why the same password gives a different hash every time — the salt is
new — and why a hash can still be checked years later: everything needed to run
the scheme again is written in it.

## What it reads

| Scheme | Written as | Read | Checked | Made | Standing |
|---|---|---|---|---|---|
| Argon2id | `$argon2id$` | yes | yes | yes | Good |
| Argon2i, Argon2d | `$argon2i$`, `$argon2d$` | yes | yes | — | Good |
| scrypt | `$scrypt$` | yes | yes | yes | Good |
| scrypt, as `crypt` writes it | `$7$` | yes | — | — | Good |
| yescrypt | `$y$` | yes | yes | yes | Good |
| bcrypt | `$2a$`, `$2b$`, `$2x$`, `$2y$` | yes | yes | yes (`$2b$`) | Good |
| PBKDF2-SHA256, -SHA512 | `$pbkdf2-sha256$` (PHC and passlib), `pbkdf2_sha256$` (Django) | yes | yes | yes (SHA-256, PHC) | Acceptable |
| PBKDF2-SHA1 | `$pbkdf2$`, `pbkdf2_sha1$` | yes | — | — | Dated |
| SHA-512 crypt | `$6$` | yes | yes | yes | Dated |
| SHA-256 crypt | `$5$` | yes | yes | — | Dated |
| MD5 crypt | `$1$` | yes | yes | — | Weak |
| NTLM | 32 hex digits | yes | yes | — | Weak |

**Standing** is said on the screen with every hash:

* **Good** — each guess costs an attacker real time or memory.
* **Acceptable** — sound, but cheap to attack on graphics cards unless the
  iteration count is high.
* **Dated** — not broken, and no longer what anybody should choose.
* **Weak** — fast to guess against. A password stored this way is not
  protected.

Nothing dated or weak is offered for making, however readily it is read.

**Thirty-two hex digits** say nothing about how they were made. They are taken
for NTLM, and the screen says that a plain MD5 looks the same.

## Making a hash

The settings open on what is recommended today (OWASP's figures) and can be
changed:

| Scheme | Settings | Opens on |
|---|---|---|
| Argon2id | memory, passes, lanes | 19 MiB, 2, 1 |
| scrypt | cost, as a power of two | 17 (128 MiB) |
| yescrypt | — | what Linux distributions use (16 MiB) |
| bcrypt | cost | 12 |
| PBKDF2-SHA256 | iterations | 600 000 |
| SHA-512 crypt | rounds | 656 000 |

A new random salt every time: press Make twice and the two hashes differ, and
both check.

## A password is a secret while it is here

* Its field is **masked**, and once a password has been used the form shows a
  **fresh, empty field** in its place.
* It is **never kept**: read out of the call that carried it, used for the one
  calculation, and dropped.
* It is **never logged** and never put on the screen.
* Nothing is stored — not on disk, and not in Limen's vault.

## What will not be run

A stored hash is input like any other, and `m=4294967295` is a way to ask for
four terabytes. A hash whose settings ask for more than this is read, said to be
too much, and not run:

| | Limit |
|---|---|
| Memory (Argon2, scrypt, yescrypt) | 1 GiB |
| Argon2 passes | 64 |
| bcrypt cost | 16 |
| PBKDF2 iterations | 20 000 000 |
| SHA crypt rounds | 5 000 000 |

Within those limits a check takes as long as the hash's settings say — that is
what they are for — and the screen waits for it.

## For other modules

Provides `password.hash`.

```
schemes                              -> which schemes there are
describe {"hash"}                    -> what a stored hash says about itself
verify   {"hash", "password"}        -> whether the password is that hash's
hash     {"password", "scheme"?, …}  -> a new hash, with a fresh salt
```

`describe` answers `{"known": false}` for what is none of the formats known —
an answer, since "what is this" was the question. Otherwise `scheme`, `label`,
`standing` (`good`, `acceptable`, `dated`, `weak`), `format`, `settings`,
`can_verify`, `too_costly` and `ambiguous`.

`verify` answers `{"match": true|false, "scheme", "standing"}` when the password
was checked. When it could not be — an unknown format, one that is only read,
settings that will not be run — that is an **error** saying which, never
`match: false`: "could not check" must not be mistaken for "wrong password".

`hash` makes Argon2id unless `scheme` names another of `argon2id`, `scrypt`,
`yescrypt`, `bcrypt`, `pbkdf2_sha256`, `sha512crypt`. The settings are
`memory_mib`, `passes`, `lanes`, `cost` and `rounds`; left out, they are the
recommended ones, and only those the scheme has are read.

## It needs almost nothing

* `subprocess` — only to reach the clipboard on Linux and macOS when a hash
  that was made is copied, through the desktop's own tool (`wl-copy`, `xclip`,
  `xsel`; `pbcopy`). On Windows the system is asked directly.

No `filesystem`: no file is read or written. No `network`: nothing leaves the
machine. No `secrets`: nothing is kept.

## Building

```
scripts/package.sh
```

builds the library for this platform into `dist/`, with its checksum, and
refreshes the copy a locally-run Limen loads.

## Languages

English and Ukrainian.

## Licence

GPL-3.0-or-later.
