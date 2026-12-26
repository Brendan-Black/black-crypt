//! BLAKE2b (RFC 7693): a hash of 1 to 64 bytes, with a key or without.
//!
//! With a key, only those who have it can compute the hash: it authenticates data, and makes new
//! keys from one. The digest's length is part of what is hashed, so a short digest isn't the start
//! of a longer one.

use std::fmt;

use crate::MIXINGS;
use crate::secret::{Secret, redacted, wipe, write_bytes};

const BLOCK: usize = 128;
pub(crate) const MAX_OUTPUT: usize = 64;
const MAX_KEY: usize = 64;

/// The same as SHA-512's (FIPS 180-4 section 5.3.5).
const INITIAL: [u64; 8] = [
	0x6a09_e667_f3bc_c908,
	0xbb67_ae85_84ca_a73b,
	0x3c6e_f372_fe94_f82b,
	0xa54f_f53a_5f1d_36f1,
	0x510e_527f_ade6_82d1,
	0x9b05_688c_2b3e_6c1f,
	0x1f83_d9ab_fb41_bd6b,
	0x5be0_cd19_137e_2179,
];

/// Which numbers of the block each round takes, two to a mixing. The last two rounds use the first two rows again.
const SCHEDULE: [[usize; 16]; 10] = [
	[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
	[14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
	[11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
	[7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
	[9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
	[2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
	[12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
	[13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
	[6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
	[10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
const ROUNDS: usize = 12;

/// A BLAKE2b hash with an `N`-byte digest, given its data in one piece or several. `N` must be from 1 to 64; anything
/// else doesn't compile.
///
/// ```
/// use black_crypt::blake2b::Blake2b;
///
/// let mut hash = Blake2b::<8>::new();
/// hash.update(b"some ");
/// hash.update(b"data");
/// let digest: [u8; 8] = hash.finish();
/// ```
///
/// ```compile_fail
/// black_crypt::blake2b::Blake2b::<65>::new();
/// ```
///
/// ```compile_fail
/// black_crypt::blake2b::Blake2b::<0>::new();
/// ```
///
/// ```compile_fail
/// black_crypt::blake2b::Blake2b::<32>::keyed(&[0; 65]);
/// ```
///
/// ```compile_fail
/// black_crypt::blake2b::Blake2b::<32>::keyed(&[]);
/// ```
///
/// The state is in one heap allocation, so that moving this leaves no copy of it behind.
pub struct Blake2b<const N: usize>(Box<Hasher>);

impl<const N: usize> Blake2b<N> {
	const OUTPUT_LENGTH_IS_VALID: () = assert!(1 <= N && N <= MAX_OUTPUT, "a BLAKE2b digest is 1 to 64 bytes");

	#[expect(clippy::new_without_default, reason = "a default would hide that the digest's length has to be chosen")]
	pub fn new() -> Self {
		const { Self::OUTPUT_LENGTH_IS_VALID };
		Blake2b(Box::new(Hasher::new(N)))
	}

	/// A hash with a key of 1 to 64 bytes; any other length doesn't compile.
	pub fn keyed<const K: usize>(key: &[u8; K]) -> Self {
		const { Self::OUTPUT_LENGTH_IS_VALID };
		const { assert!(1 <= K && K <= MAX_KEY, "a BLAKE2b key is 1 to 64 bytes") };
		let mut hasher = Box::new(Hasher::new(N));
		// Only now that it has its place: a key given to `new` would leave a copy where that built it.
		hasher.set_key(key);
		Blake2b(hasher)
	}

	pub fn update(&mut self, data: &[u8]) {
		self.0.update(data);
	}

	/// The digest. It is returned as plain bytes, which nothing wipes; when it is a secret, use [`Blake2b::finish_secret`].
	pub fn finish(mut self) -> [u8; N] {
		let mut digest = [0; N];
		self.0.finish(&mut digest);
		digest
	}

	/// The digest, for when it is a secret itself, such as a new key.
	pub fn finish_secret(mut self) -> Secret<N> {
		let mut digest = Secret::zeroed();
		self.0.finish(digest.as_mut_bytes());
		digest
	}
}

impl<const N: usize> fmt::Debug for Blake2b<N> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		redacted(f, "Blake2b")
	}
}

/// BLAKE2b with a digest length known only at run time, as Argon2id's longer hash needs.
pub(crate) struct Hasher {
	state: [u64; 8],
	buffer: [u8; BLOCK],
	/// How much of the buffer is filled. A full one waits until there is more, since the last block is treated differently.
	filled: usize,
	/// The input bytes up to the end of the last block compressed.
	count: u128,
}

impl Hasher {
	/// A hash without a key. The output length must be from 1 to 64.
	pub(crate) fn new(output: usize) -> Self {
		debug_assert!((1..=MAX_OUTPUT).contains(&output), "output {output}");
		let mut state = INITIAL;
		state[0] ^= 0x0101_0000 ^ output as u64;
		Hasher { state, buffer: [0; BLOCK], filled: 0, count: 0 }
	}

	/// Gives a new hasher, before any data, its key of 1 to 64 bytes.
	pub(crate) fn set_key(&mut self, key: &[u8]) {
		debug_assert!((1..=MAX_KEY).contains(&key.len()) && self.filled == 0 && self.count == 0, "key {}", key.len());
		self.state[0] ^= (key.len() as u64) << 8;
		self.buffer[..key.len()].copy_from_slice(key);
		self.filled = BLOCK;
	}

	pub(crate) fn update(&mut self, mut data: &[u8]) {
		while !data.is_empty() {
			if self.filled == BLOCK {
				self.count += BLOCK as u128;
				compress(&mut self.state, &self.buffer, self.count, false);
				self.filled = 0;
			}
			let (now, later) = data.split_at(data.len().min(BLOCK - self.filled));
			self.buffer[self.filled..][..now.len()].copy_from_slice(now);
			self.filled += now.len();
			data = later;
		}
	}

	/// Fills `digest`, whose length must be the output length given to [`Hasher::new`]. The hasher can't be used again.
	/// It isn't taken by value, since the copy it was taken from would stay behind unwiped.
	pub(crate) fn finish(&mut self, digest: &mut [u8]) {
		self.buffer[self.filled..].fill(0);
		self.count += self.filled as u128;
		compress(&mut self.state, &self.buffer, self.count, true);
		for (bytes, number) in digest.chunks_mut(8).zip(&mut self.state) {
			write_bytes(number, bytes);
		}
	}
}

impl Drop for Hasher {
	fn drop(&mut self) {
		wipe(&mut self.state);
		wipe(&mut self.buffer);
	}
}

fn compress(state: &mut [u64; 8], block: &[u8; BLOCK], count: u128, last: bool) {
	let mut numbers = [0; 16];
	for (number, bytes) in numbers.iter_mut().zip(block.as_chunks().0) {
		*number = u64::from_le_bytes(*bytes);
	}
	let mut working = [0; 16];
	start(&mut working, state, count, last);
	for index in 0..ROUNDS {
		round(&mut working, &numbers, index);
	}
	for (i, number) in state.iter_mut().enumerate() {
		*number ^= working[i] ^ working[i + 8];
	}
	wipe(&mut numbers);
	wipe(&mut working);
}

/// Sets the sixteen working numbers for the first round.
fn start(working: &mut [u64; 16], state: &[u64; 8], count: u128, last: bool) {
	working[..8].copy_from_slice(state);
	working[8..].copy_from_slice(&INITIAL);
	working[12] ^= count as u64;
	working[13] ^= (count >> 64) as u64;
	if last {
		working[14] = !working[14];
	}
}

#[inline(always)]
fn round(working: &mut [u64; 16], numbers: &[u64; 16], index: usize) {
	let row = &SCHEDULE[index % SCHEDULE.len()];
	for (positions, chosen) in MIXINGS.into_iter().zip(row.as_chunks::<2>().0) {
		mix(working, positions, numbers[chosen[0]], numbers[chosen[1]]);
	}
}

#[inline(always)]
fn mix(v: &mut [u64; 16], [a, b, c, d]: [usize; 4], first: u64, second: u64) {
	v[a] = v[a].wrapping_add(v[b]).wrapping_add(first);
	v[d] = (v[d] ^ v[a]).rotate_right(32);
	v[c] = v[c].wrapping_add(v[d]);
	v[b] = (v[b] ^ v[c]).rotate_right(24);
	v[a] = v[a].wrapping_add(v[b]).wrapping_add(second);
	v[d] = (v[d] ^ v[a]).rotate_right(16);
	v[c] = v[c].wrapping_add(v[d]);
	v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[cfg(test)]
mod tests;
