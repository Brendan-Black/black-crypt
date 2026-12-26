//! ChaCha20-Poly1305 (RFC 8439): encrypts data, and refuses to decrypt what was altered.
//!
//! **Never use a nonce twice with one key.** The keystream depends only on the two, so two messages
//! sealed with the same pair can be exclusive-ored together and it drops out, leaving the plaintexts
//! mixed with each other: whoever knows most of one can read the other. The key that authenticates
//! repeats too, and from two tags under it an attacker can work it out and forge messages. One
//! repetition is enough for both, and this crate can't check for it. Nor should a 12-byte nonce be
//! picked at random (RFC 8439 section 2.6): count, or make a new key for every message.

use std::error::Error;
use std::fmt;

use crate::chacha20;
use crate::poly1305::Poly1305;
use crate::secret::{Secret, equal, redacted, wipe};

/// The longest message, in bytes: as many blocks as a 32-bit counter that starts at 1 can count.
pub const MAX_LENGTH: u64 = 274_877_906_880;

/// The key's half of what must never repeat; see [the module](self).
pub struct Key(Secret<32>);

impl Key {
	/// Copies the bytes. The caller's copy is the caller's to overwrite.
	pub fn new(bytes: &[u8; 32]) -> Self {
		Key(Secret::new(bytes))
	}
}

/// Takes the secret over without copying it.
impl From<Secret<32>> for Key {
	fn from(secret: Secret<32>) -> Self {
		Key(secret)
	}
}

impl fmt::Debug for Key {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		redacted(f, "Key")
	}
}

/// A number used once: never twice with the same key, and why is said in [the module](self). It isn't a secret.
#[derive(Clone, Copy, Debug)]
pub struct Nonce([u8; 12]);

impl Nonce {
	pub fn new(bytes: [u8; 12]) -> Self {
		Nonce(bytes)
	}
}

/// What proves that a message wasn't altered. It isn't a secret, but it has no `==`: [`open`] compares it, in constant time.
#[derive(Clone, Copy, Debug)]
pub struct Tag([u8; 16]);

impl Tag {
	pub fn new(bytes: [u8; 16]) -> Self {
		Tag(bytes)
	}

	pub fn as_bytes(&self) -> &[u8; 16] {
		&self.0
	}
}

/// The message is longer than [`MAX_LENGTH`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageTooLong {
	pub length: u64,
}

impl fmt::Display for MessageTooLong {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "a message of {} bytes is too long to encrypt: the most is {MAX_LENGTH}", self.length)
	}
}

impl Error for MessageTooLong {}

/// Why a message wasn't opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
	/// The tag doesn't match. Nothing says which of the inputs was wrong, or how.
	Failed,
	/// No message this long can have been sealed.
	TooLong(MessageTooLong),
}

impl fmt::Display for OpenError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			OpenError::Failed => f.write_str("the data could not be authenticated"),
			OpenError::TooLong(error) => error.fmt(f),
		}
	}
}

impl Error for OpenError {}

impl From<MessageTooLong> for OpenError {
	fn from(error: MessageTooLong) -> Self {
		OpenError::TooLong(error)
	}
}

/// Encrypts `text` where it is, and returns the tag that [`open`] needs. The nonce must never have been
/// used with this key before: a second use gives away both messages and lets an attacker forge others
/// ([the module](self) says how).
///
/// The associated data isn't encrypted, but the tag covers it: `open` must be given the same.
/// On an error the text is as it was.
pub fn seal(key: &Key, nonce: &Nonce, associated: &[u8], text: &mut [u8]) -> Result<Tag, MessageTooLong> {
	check_length(text.len() as u64)?;
	chacha20::apply(key.0.as_bytes(), &nonce.0, 1, text);
	let mut tag = Tag([0; 16]);
	compute_tag(key, nonce, associated, text, &mut tag);
	Ok(tag)
}

/// Decrypts `text` where it is, if the key, the nonce, the associated data, the ciphertext and the tag
/// are all those of one [`seal`]. Otherwise nothing is decrypted, and the text is as it was.
pub fn open(key: &Key, nonce: &Nonce, associated: &[u8], text: &mut [u8], expected: &Tag) -> Result<(), OpenError> {
	check_length(text.len() as u64)?;
	let mut right = Tag([0; 16]);
	compute_tag(key, nonce, associated, text, &mut right);
	let authentic = equal(&right.0, &expected.0);
	// When the message is refused, this would let whoever sees it have the message accepted.
	wipe(&mut right.0);
	if !authentic {
		return Err(OpenError::Failed);
	}
	chacha20::apply(key.0.as_bytes(), &nonce.0, 1, text);
	Ok(())
}

fn check_length(length: u64) -> Result<(), MessageTooLong> {
	if length > MAX_LENGTH { Err(MessageTooLong { length }) } else { Ok(()) }
}

/// Makes the tag of a ciphertext (RFC 8439 section 2.8).
fn compute_tag(key: &Key, nonce: &Nonce, associated: &[u8], ciphertext: &[u8], tag: &mut Tag) {
	let mut keystream = [0; chacha20::BLOCK];
	chacha20::block(key.0.as_bytes(), &nonce.0, 0, &mut keystream);
	let mut authenticator = Poly1305::new();
	authenticator.set_key(keystream.first_chunk().expect("32 is less than 64"));
	wipe(&mut keystream);

	authenticator.update_padded(associated);
	authenticator.update_padded(ciphertext);
	let mut lengths = [0; 16];
	lengths[..8].copy_from_slice(&(associated.len() as u64).to_le_bytes());
	lengths[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
	authenticator.update_padded(&lengths);
	authenticator.finish(&mut tag.0);
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn the_length_limit() {
		assert_eq!(check_length(MAX_LENGTH - 1), Ok(()));
		assert_eq!(check_length(MAX_LENGTH), Ok(()));
		assert_eq!(check_length(MAX_LENGTH + 1), Err(MessageTooLong { length: 274_877_906_881 }));
	}
}
