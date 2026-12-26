//! Authenticated encryption, passphrase key derivation and hashing, with no dependencies and no
//! `unsafe`:
//!
//! - [`aead`]: ChaCha20-Poly1305 (RFC 8439), which encrypts data and refuses it if it was altered.
//! - [`argon2id`]: Argon2id (RFC 9106), which makes a key from a passphrase.
//! - [`blake2b`]: BLAKE2b (RFC 7693), a hash, with a key or without.
//!
//! **This code was written from the standards and has not been independently reviewed.**
//!
//! The crate makes no random bytes: salts, seeds and nonces are passed in.
//!
//! # What it does about secrets, and what it can't
//!
//! Types that hold a secret ([`Secret`], [`aead::Key`], [`argon2id::Passphrase`],
//! [`blake2b::Blake2b`]) can't be cloned, don't show their content in their debug form, have no
//! `==`, and overwrite themselves with zeros when dropped. The operations also overwrite their
//! tables, hash states, buffers, keystream and one-time keys, where they stand, before they return.
//!
//! What they don't overwrite:
//!
//! - the sixteen working words of Argon2id's permutation, whose last values stay on the stack: that
//!   would cost speed at every call;
//! - single numbers that the compiler puts on the stack while it computes. An unoptimised build
//!   leaves some of these behind, from Argon2id's blocks and BLAKE2b's rounds among others;
//! - the digest that [`Blake2b::finish`](blake2b::Blake2b::finish) returns as plain bytes, which may
//!   leave a copy on the stack too. For a secret there is
//!   [`finish_secret`](blake2b::Blake2b::finish_secret).
//!
//! And all of it is best effort. Safe Rust has no write that the compiler must keep; values that move
//! leave their old bytes behind; registers and the stack are out of reach; and so are swap,
//! hibernation and core dumps. To leave fewer copies, each secret lives in one heap allocation of its
//! full size, which stays where it is when its owner moves.
//!
//! No branch, table index or division in this crate depends on secret bytes, with one exception, by
//! design (RFC 9106 section 3.4.1.3): after its first half pass, Argon2id reads memory at places that
//! depend on the passphrase, and the branches and remainders that work out those places depend on it
//! too. This is about what the source says: safe Rust can't promise what the compiler makes of it.
//!
//! # Example
//!
//! ```
//! use black_crypt::aead::{self, Key, Nonce};
//! use black_crypt::argon2id::{self, Costs, Passphrase, Salt};
//!
//! let passphrase = Passphrase::new(b"correct horse".to_vec());
//! // 64 KiB is far too little for real use; the salt and the nonce would be the caller's own.
//! let key = Key::from(argon2id::derive(&passphrase, Salt::new(b"sixteen bytes ok")?, Costs::new(64, 1, 1)?)?);
//! let nonce = Nonce::new([0; 12]);
//!
//! let mut data = b"attack at dawn".to_vec();
//! let tag = aead::seal(&key, &nonce, b"header", &mut data)?;
//! assert_ne!(data, b"attack at dawn");
//!
//! aead::open(&key, &nonce, b"header", &mut data, &tag)?;
//! assert_eq!(data, b"attack at dawn");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod aead;
pub mod argon2id;
pub mod blake2b;
mod chacha20;
#[cfg(test)]
mod hex;
#[cfg(test)]
mod openssl;
mod poly1305;
mod secret;

pub use secret::{Secret, equal};

/// The positions, in a state of sixteen numbers seen as four rows of four, that each of a double
/// round's eight steps works on: the four columns, then the four diagonals. ChaCha20, BLAKE2b and
/// Argon2id's permutation all share it.
const MIXINGS: [[usize; 4]; 8] = [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15], [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]];
