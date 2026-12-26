//! The ChaCha20 cipher (RFC 8439 sections 2.1 to 2.4).

use crate::MIXINGS;
use crate::secret::wipe;

pub(crate) const BLOCK: usize = 64;

/// "expand 32-byte k", as four little-endian numbers.
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
/// Where the block counter is in the state.
const COUNTER: usize = 12;
const DOUBLE_ROUNDS: usize = 10;

/// The state before the rounds, for one key and nonce. Holds the key, so it's wiped when dropped.
struct State([u32; 16]);

impl State {
	/// All zeros, to be filled by [`State::set`] where it stands, so that no copy of the key is left elsewhere.
	fn new() -> Self {
		State([0; 16])
	}

	fn set(&mut self, key: &[u8; 32], nonce: &[u8; 12], counter: u32) {
		let state = &mut self.0;
		state[..4].copy_from_slice(&CONSTANTS);
		read_words(&mut state[4..COUNTER], key);
		state[COUNTER] = counter;
		read_words(&mut state[COUNTER + 1..], nonce);
	}

	/// The keystream block of this state.
	fn block(&self, keystream: &mut [u8; BLOCK]) {
		let mut working = self.0;
		for _ in 0..DOUBLE_ROUNDS {
			for positions in MIXINGS {
				quarter_round(&mut working, positions);
			}
		}
		for ((bytes, mixed), original) in keystream.as_chunks_mut().0.iter_mut().zip(&working).zip(&self.0) {
			*bytes = mixed.wrapping_add(*original).to_le_bytes();
		}
		// With the keystream, this gives the key back.
		wipe(&mut working);
	}
}

impl Drop for State {
	fn drop(&mut self) {
		wipe(&mut self.0);
	}
}

fn read_words(words: &mut [u32], bytes: &[u8]) {
	for (word, bytes) in words.iter_mut().zip(bytes.as_chunks().0) {
		*word = u32::from_le_bytes(*bytes);
	}
}

#[inline(always)]
fn quarter_round(state: &mut [u32; 16], [a, b, c, d]: [usize; 4]) {
	state[a] = state[a].wrapping_add(state[b]);
	state[d] = (state[d] ^ state[a]).rotate_left(16);
	state[c] = state[c].wrapping_add(state[d]);
	state[b] = (state[b] ^ state[c]).rotate_left(12);
	state[a] = state[a].wrapping_add(state[b]);
	state[d] = (state[d] ^ state[a]).rotate_left(8);
	state[c] = state[c].wrapping_add(state[d]);
	state[b] = (state[b] ^ state[c]).rotate_left(7);
}

/// Writes the keystream block with the given counter.
pub(crate) fn block(key: &[u8; 32], nonce: &[u8; 12], counter: u32, keystream: &mut [u8; BLOCK]) {
	let mut state = State::new();
	state.set(key, nonce, counter);
	state.block(keystream);
}

/// Exclusive-ors the text with the keystream, whose first block has the given counter. Encrypts and decrypts alike.
pub(crate) fn apply(key: &[u8; 32], nonce: &[u8; 12], counter: u32, text: &mut [u8]) {
	let mut state = State::new();
	state.set(key, nonce, counter);
	let mut keystream = [0; BLOCK];
	for piece in text.chunks_mut(BLOCK) {
		state.block(&mut keystream);
		for (byte, mask) in piece.iter_mut().zip(&keystream) {
			*byte ^= mask;
		}
		// Only ever wraps after the last block of the longest message, when it isn't used again.
		state.0[COUNTER] = state.0[COUNTER].wrapping_add(1);
	}
	wipe(&mut keystream);
}

#[cfg(test)]
mod tests;
