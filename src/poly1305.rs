//! The Poly1305 authenticator (RFC 8439 section 2.5).
//!
//! Numbers modulo 2^130 - 5 are kept as two 64-bit limbs and a small third one. No branch depends on them.

use std::hint::black_box;

use crate::secret::{wipe, write_bytes};

const BLOCK: usize = 16;

/// The bits of the multiplier that stay: not the top four of bytes 3, 7, 11 and 15, nor the bottom two of bytes 4, 8 and 12.
const LOW_MASK: u64 = 0x0fff_fffc_0fff_ffff;
const HIGH_MASK: u64 = 0x0fff_fffc_0fff_fffc;

pub(crate) struct Poly1305 {
	multiplier: [u64; 2],
	addend: [u64; 2],
	/// Below 2^130 + 2^66 between blocks: partly reduced.
	accumulator: [u64; 3],
}

impl Poly1305 {
	/// Without its key, which is written where the authenticator stands, so that no copy of it is left elsewhere.
	pub(crate) fn new() -> Self {
		Poly1305 { multiplier: [0; 2], addend: [0; 2], accumulator: [0; 3] }
	}

	/// The key must be used for one message only.
	pub(crate) fn set_key(&mut self, key: &[u8; 32]) {
		let (low, high) = split(key.first_chunk().expect("16 is less than 32"));
		let (addend_low, addend_high) = split(key.last_chunk().expect("16 is less than 32"));
		self.multiplier = [low & LOW_MASK, high & HIGH_MASK];
		self.addend = [addend_low, addend_high];
	}

	/// Takes in the data, then zero bytes up to a multiple of 16, as the AEAD construction pads its parts.
	pub(crate) fn update_padded(&mut self, data: &[u8]) {
		let (blocks, rest) = data.as_chunks();
		for block in blocks {
			self.block(block, 1);
		}
		if !rest.is_empty() {
			let mut last = [0; BLOCK];
			last[..rest.len()].copy_from_slice(rest);
			self.block(&last, 1);
		}
	}

	/// Adds a 16-byte piece, with `above` as the byte that follows it, and multiplies.
	pub(crate) fn block(&mut self, block: &[u8; BLOCK], above: u64) {
		let (low, high) = split(block);
		let [h0, h1, h2] = self.accumulator;
		let (h0, carry) = h0.overflowing_add(low);
		let (h1, carry) = add_carry(h1, high, carry);
		let h2 = h2 + above + u64::from(carry);

		// 2^130 is 5 modulo the prime, and the high half of the multiplier is a multiple of four, so 2^128 times it is
		// five quarters of it.
		let [r0, r1] = self.multiplier;
		let folded = r1 + (r1 >> 2);
		// r0 and r1 are below 2^60, folded below 2^61 and h2 below 8, so none of these sums overflow.
		let d0 = wide(h0, r0) + wide(h1, folded);
		let d1 = wide(h0, r1) + wide(h1, r0) + wide(h2, folded) + (d0 >> 64);
		let d2 = h2 * r0 + (d1 >> 64) as u64;

		// What is above 2^130 comes back in at the bottom, five times.
		let (h0, carry) = (d0 as u64).overflowing_add((d2 >> 2) * 5);
		let (h1, carry) = (d1 as u64).overflowing_add(u64::from(carry));
		self.accumulator = [h0, h1, (d2 & 3) + u64::from(carry)];
	}

	/// It isn't taken by value, since the copy it was taken from would stay behind unwiped.
	pub(crate) fn finish(&self, tag: &mut [u8; BLOCK]) {
		let [h0, h1, h2] = self.accumulator;
		// The accumulator is less than twice the prime, so it is over the prime exactly if adding 5 reaches 2^130, and
		// then that sum without its top bits is the reduced value. Compute both, and select with a mask.
		let (g0, carry) = h0.overflowing_add(5);
		let (g1, carry) = h1.overflowing_add(u64::from(carry));
		let g2 = h2 + u64::from(carry);
		let mask = black_box((g2 >> 2).wrapping_neg());
		let low = (h0 & !mask) | (g0 & mask);
		let high = (h1 & !mask) | (g1 & mask);

		let (mut low, carry) = low.overflowing_add(self.addend[0]);
		let (mut high, _) = add_carry(high, self.addend[1], carry);
		let (first, second) = tag.split_at_mut(8);
		write_bytes(&mut low, first);
		write_bytes(&mut high, second);
	}
}

impl Drop for Poly1305 {
	fn drop(&mut self) {
		wipe(&mut self.multiplier);
		wipe(&mut self.addend);
		wipe(&mut self.accumulator);
	}
}

fn split(bytes: &[u8; BLOCK]) -> (u64, u64) {
	let number = u128::from_le_bytes(*bytes);
	(number as u64, (number >> 64) as u64)
}

fn wide(a: u64, b: u64) -> u128 {
	u128::from(a) * u128::from(b)
}

fn add_carry(a: u64, b: u64, carry: bool) -> (u64, bool) {
	let sum = u128::from(a) + u128::from(b) + u128::from(carry);
	(sum as u64, (sum >> 64) as u8 != 0)
}

#[cfg(test)]
mod tests;
