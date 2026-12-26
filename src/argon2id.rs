//! Argon2id, version 19 (RFC 9106): makes a key from a passphrase, at a cost in memory and time that
//! whoever tries to guess the passphrase has to pay for every guess.

use std::error::Error;
use std::fmt;
use std::ops::RangeInclusive;

use crate::MIXINGS;
use crate::blake2b::{Hasher, MAX_OUTPUT};
use crate::secret::{Secret, redacted, wipe};

const VERSION: u32 = 19;
/// The number for Argon2id, among the RFC's three variants.
const TYPE: u32 = 2;
/// The segments each lane is cut into.
const SEGMENTS: usize = 4;

const MIN_BLOCKS_PER_LANE: u32 = 8;
/// The most bytes in the passphrase, the salt, the secret and the associated data, whose lengths are hashed as 32-bit numbers.
const MAX_INPUT: u64 = u32::MAX as u64;
const LANES: RangeInclusive<u64> = 1..=(1 << 24) - 1;
const PASSES: RangeInclusive<u64> = 1..=u32::MAX as u64;
const SALT_LENGTH: RangeInclusive<u64> = 8..=MAX_INPUT;
const OUTPUT_LENGTH: RangeInclusive<u64> = 4..=1024;

/// The numbers in a block.
const NUMBERS: usize = 128;
/// 1024 bytes, as 64-bit numbers.
type Block = [u64; NUMBERS];
const ZERO: Block = [0; NUMBERS];

/// A passphrase, overwritten with zeros when dropped. It may be empty; whether that is allowed is the caller's policy.
pub struct Passphrase(Vec<u8>);

impl Passphrase {
	/// Takes the bytes over without copying them. A vector that grew while it was filled has left copies behind already:
	/// give it its full size first.
	pub fn new(bytes: Vec<u8>) -> Self {
		Passphrase(bytes)
	}

	fn wipe(&mut self) {
		// The part beyond the length may still hold what was there before a truncation.
		self.0.resize(self.0.capacity(), 0);
		wipe(&mut self.0);
	}
}

impl Drop for Passphrase {
	fn drop(&mut self) {
		self.wipe();
	}
}

impl fmt::Debug for Passphrase {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		redacted(f, "Passphrase")
	}
}

/// A salt of 8 bytes or more; 16 are recommended. It isn't a secret, but should be different for every key derived.
#[derive(Clone, Copy, Debug)]
pub struct Salt<'a>(&'a [u8]);

impl<'a> Salt<'a> {
	pub fn new(bytes: &'a [u8]) -> Result<Self, OutOfRange> {
		check(Parameter::SaltLength, bytes.len() as u64, SALT_LENGTH)?;
		Ok(Salt(bytes))
	}
}

/// What a derivation costs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Costs {
	memory: u32,
	passes: u32,
	lanes: u32,
}

impl Costs {
	/// Memory in KiB, at least 8 for each lane; passes over it, at least 1; and lanes, from 1 to 2^24 - 1.
	///
	/// The lanes are filled one after another, so more of them don't make it quicker here. Costs near the top of these
	/// ranges are accepted if the memory can be had: bounding costs that someone else may have chosen is the caller's job.
	pub fn new(memory: u32, passes: u32, lanes: u32) -> Result<Self, OutOfRange> {
		check(Parameter::Lanes, u64::from(lanes), LANES)?;
		check(Parameter::Memory, u64::from(memory), u64::from(MIN_BLOCKS_PER_LANE * lanes)..=u64::from(u32::MAX))?;
		check(Parameter::Passes, u64::from(passes), PASSES)?;
		Ok(Costs { memory, passes, lanes })
	}

	/// The blocks in each lane: the memory, rounded down so that every segment has as many.
	fn columns(self) -> usize {
		self.memory as usize / (SEGMENTS * self.lanes as usize) * SEGMENTS
	}
}

/// The RFC's optional inputs, for data derived for others that use them.
#[derive(Clone, Copy, Default)]
pub struct Extras<'a> {
	/// A key that is kept apart from the passphrase.
	pub secret: &'a [u8],
	/// Data to bind the result to.
	pub associated: &'a [u8],
}

impl fmt::Debug for Extras<'_> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		redacted(f, "Extras")
	}
}

/// What can be out of range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parameter {
	/// In KiB.
	Memory,
	Passes,
	Lanes,
	/// This and the other lengths are in bytes.
	OutputLength,
	PassphraseLength,
	SaltLength,
	SecretLength,
	AssociatedLength,
}

impl fmt::Display for Parameter {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str(match self {
			Parameter::Memory => "memory in KiB",
			Parameter::Passes => "number of passes",
			Parameter::Lanes => "number of lanes",
			Parameter::OutputLength => "output length",
			Parameter::PassphraseLength => "passphrase length",
			Parameter::SaltLength => "salt length",
			Parameter::SecretLength => "secret length",
			Parameter::AssociatedLength => "associated data length",
		})
	}
}

/// A parameter was outside its limits, which are inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfRange {
	pub parameter: Parameter,
	pub value: u64,
	pub low: u64,
	pub high: u64,
}

impl fmt::Display for OutOfRange {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "Argon2id {} must be between {} and {}, not {}", self.parameter, self.low, self.high, self.value)
	}
}

impl Error for OutOfRange {}

/// Why no key was derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeriveError {
	OutOfRange(OutOfRange),
	/// The memory couldn't be allocated.
	NotEnoughMemory {
		kib: u32,
	},
}

impl fmt::Display for DeriveError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			DeriveError::OutOfRange(error) => error.fmt(f),
			DeriveError::NotEnoughMemory { kib } => write!(f, "couldn't allocate the {kib} KiB that Argon2id was asked to use"),
		}
	}
}

impl Error for DeriveError {}

impl From<OutOfRange> for DeriveError {
	fn from(error: OutOfRange) -> Self {
		DeriveError::OutOfRange(error)
	}
}

/// Derives `N` bytes, from 4 to 1024, from a passphrase. The same inputs always give the same bytes, and another
/// length gives altogether different ones.
///
/// All the working memory is asked for before any work, and a refusal is an error. A system that promises memory it
/// doesn't have may still stop the process later.
pub fn derive<const N: usize>(passphrase: &Passphrase, salt: Salt<'_>, costs: Costs) -> Result<Secret<N>, DeriveError> {
	derive_with(passphrase, salt, costs, Extras::default())
}

/// [`derive()`], with the RFC's optional inputs too.
pub fn derive_with<const N: usize>(passphrase: &Passphrase, salt: Salt<'_>, costs: Costs, extras: Extras<'_>) -> Result<Secret<N>, DeriveError> {
	check(Parameter::OutputLength, N as u64, OUTPUT_LENGTH)?;
	check(Parameter::PassphraseLength, passphrase.0.len() as u64, 0..=MAX_INPUT)?;
	check(Parameter::SecretLength, extras.secret.len() as u64, 0..=MAX_INPUT)?;
	check(Parameter::AssociatedLength, extras.associated.len() as u64, 0..=MAX_INPUT)?;

	let refused = DeriveError::NotEnoughMemory { kib: costs.memory };
	let mut table = Table::allocate(costs)?;
	let mut digest = Secret::try_zeroed().ok_or(refused)?;
	let mut output = Secret::try_zeroed().ok_or(refused)?;

	first_digest(&mut digest, N as u32, passphrase, salt, costs, extras);
	table.start(&digest);
	for pass in 0..costs.passes {
		table.fill(pass);
	}
	table.finish(output.as_mut_bytes());
	Ok(output)
}

fn check(parameter: Parameter, value: u64, limits: RangeInclusive<u64>) -> Result<(), OutOfRange> {
	if limits.contains(&value) { Ok(()) } else { Err(OutOfRange { parameter, value, low: *limits.start(), high: *limits.end() }) }
}

/// The digest of all the inputs (RFC 9106 section 3.2, step 1). Their lengths have been checked to fit 32 bits.
fn first_digest(digest: &mut Secret<MAX_OUTPUT>, output: u32, passphrase: &Passphrase, salt: Salt<'_>, costs: Costs, extras: Extras<'_>) {
	let mut hasher = Hasher::new(MAX_OUTPUT);
	for number in [costs.lanes, output, costs.memory, costs.passes, VERSION, TYPE] {
		hasher.update(&number.to_le_bytes());
	}
	for input in [&passphrase.0, salt.0, extras.secret, extras.associated] {
		hasher.update(&(input.len() as u32).to_le_bytes());
		hasher.update(input);
	}
	hasher.finish(digest.as_mut_bytes());
}

/// The RFC's variable-length hash (section 3.3), of the parts one after another.
fn long_hash(parts: &[&[u8]], output: &mut [u8]) {
	/// How much of each digest but the last is output.
	const KEPT: usize = MAX_OUTPUT / 2;

	let mut hasher = Hasher::new(output.len().min(MAX_OUTPUT));
	hasher.update(&(output.len() as u32).to_le_bytes());
	for part in parts {
		hasher.update(part);
	}
	let mut rest = output;
	let mut digest = [0; MAX_OUTPUT];
	while rest.len() > MAX_OUTPUT {
		hasher.finish(&mut digest);
		let (now, later) = rest.split_at_mut(KEPT);
		now.copy_from_slice(&digest[..KEPT]);
		rest = later;
		hasher = Hasher::new(rest.len().min(MAX_OUTPUT));
		hasher.update(&digest);
	}
	hasher.finish(rest);
	wipe(&mut digest);
}

/// The memory being filled: a row of `columns` blocks for each lane. Wiped when dropped.
struct Table {
	blocks: Vec<Block>,
	costs: Costs,
	columns: usize,
	mixer: Mixer,
}

/// A place in the table: the pass, the segment and lane being filled, and the block's place in that segment.
#[derive(Clone, Copy)]
struct Place {
	pass: u32,
	segment: usize,
	lane: usize,
	index: usize,
}

impl Table {
	fn allocate(costs: Costs) -> Result<Self, DeriveError> {
		let columns = costs.columns();
		let count = columns * costs.lanes as usize;
		let mut blocks = Vec::new();
		// The reason it was refused says nothing that the size doesn't.
		blocks.try_reserve_exact(count).map_err(|_| DeriveError::NotEnoughMemory { kib: costs.memory })?;
		blocks.resize(count, ZERO);
		Ok(Table { blocks, costs, columns, mixer: Mixer { result: ZERO, before: ZERO } })
	}

	/// Makes the first two blocks of each lane.
	fn start(&mut self, digest: &Secret<MAX_OUTPUT>) {
		let mut bytes = [0; NUMBERS * 8];
		for (lane, row) in (0u32..).zip(self.blocks.chunks_exact_mut(self.columns)) {
			for (column, block) in (0u32..2).zip(row) {
				long_hash(&[digest.as_bytes(), &column.to_le_bytes(), &lane.to_le_bytes()], &mut bytes);
				for (number, bytes) in block.iter_mut().zip(bytes.as_chunks().0) {
					*number = u64::from_le_bytes(*bytes);
				}
			}
		}
		wipe(&mut bytes);
	}

	/// Goes over the whole table once.
	fn fill(&mut self, pass: u32) {
		for segment in 0..SEGMENTS {
			for lane in 0..self.costs.lanes as usize {
				self.fill_segment(pass, segment, lane);
			}
		}
	}

	fn fill_segment(&mut self, pass: u32, segment: usize, lane: usize) {
		let length = self.columns / SEGMENTS;
		// The first half pass reads memory at places that don't depend on the passphrase.
		let independent = pass == 0 && segment < SEGMENTS / 2;
		let mut pairs = ZERO;
		// The first two blocks of each lane are there already.
		let first = if pass == 0 && segment == 0 { 2 } else { 0 };
		for index in first..length {
			let place = Place { pass, segment, lane, index };
			let column = segment * length + index;
			let before = lane * self.columns + if column == 0 { self.columns } else { column } - 1;
			let pair = if independent {
				if index == first || index % NUMBERS == 0 {
					pairs = self.independent_pairs(place);
				}
				pairs[index % NUMBERS]
			} else {
				self.blocks[before][0]
			};
			let reference = self.reference(place, pair);

			self.mixer.mix(&self.blocks[before], &self.blocks[reference]);
			let block = &mut self.blocks[lane * self.columns + column];
			if pass == 0 {
				block.copy_from_slice(&self.mixer.result);
			} else {
				xor(block, &self.mixer.result);
			}
		}
	}

	/// The 128 numbers that choose the references of the blocks around a place, made without the passphrase.
	fn independent_pairs(&mut self, place: Place) -> Block {
		let mut input = ZERO;
		input[0] = u64::from(place.pass);
		input[1] = place.lane as u64;
		input[2] = place.segment as u64;
		input[3] = self.blocks.len() as u64;
		input[4] = u64::from(self.costs.passes);
		input[5] = u64::from(TYPE);
		input[6] = (place.index / NUMBERS) as u64 + 1;
		self.mixer.mix(&ZERO, &input);
		let once = self.mixer.result;
		self.mixer.mix(&ZERO, &once);
		self.mixer.result
	}

	/// Which block to mix in at a place (RFC 9106 section 3.4.2).
	fn reference(&self, place: Place, pair: u64) -> usize {
		let length = self.columns / SEGMENTS;
		let first = u64::from(pair as u32);
		let second = (pair >> 32) as usize;
		let lane = if place.pass == 0 && place.segment == 0 { place.lane } else { second % self.costs.lanes as usize };

		let finished = if place.pass == 0 { place.segment } else { SEGMENTS - 1 } * length;
		let candidates = if lane == place.lane {
			// Not the block just before, which is mixed in anyway.
			finished + place.index - 1
		} else {
			finished - usize::from(place.index == 0)
		};
		let oldest = if place.pass == 0 { 0 } else { (place.segment + 1) * length };

		// Below the count of candidates, and more often near 0, the newest.
		let back = (((first * first) >> 32) * candidates as u64) >> 32;
		let column = (oldest + candidates - 1 - back as usize) % self.columns;
		lane * self.columns + column
	}

	/// Makes the output from the last block of every lane.
	fn finish(&self, output: &mut [u8]) {
		let mut last = ZERO;
		for row in self.blocks.chunks_exact(self.columns) {
			xor(&mut last, &row[self.columns - 1]);
		}
		let mut bytes = [0; NUMBERS * 8];
		for (bytes, number) in bytes.as_chunks_mut().0.iter_mut().zip(&last) {
			*bytes = number.to_le_bytes();
		}
		long_hash(&[&bytes], output);
		wipe(&mut bytes);
		wipe(&mut last);
	}

	fn wipe(&mut self) {
		wipe(self.blocks.as_flattened_mut());
		wipe(&mut self.mixer.result);
		wipe(&mut self.mixer.before);
	}
}

impl Drop for Table {
	fn drop(&mut self) {
		self.wipe();
	}
}

fn xor(block: &mut Block, other: &Block) {
	for (number, other) in block.iter_mut().zip(other) {
		*number ^= other;
	}
}

/// The compression of two blocks (RFC 9106 section 3.5), with the memory it works in, so that wiping it once is enough.
struct Mixer {
	result: Block,
	/// The two blocks' exclusive or, before the permutations.
	before: Block,
}

impl Mixer {
	/// Compresses the two blocks into `result`.
	fn mix(&mut self, x: &Block, y: &Block) {
		for (i, number) in self.before.iter_mut().enumerate() {
			*number = x[i] ^ y[i];
		}
		// Copied from slice to slice: an unoptimised build makes an assignment through the stack.
		self.result.copy_from_slice(&self.before);
		for row in 0..8 {
			permute(&mut self.result, std::array::from_fn(|i| row * 16 + i));
		}
		for column in 0..8 {
			permute(&mut self.result, std::array::from_fn(|i| i / 2 * 16 + column * 2 + i % 2));
		}
		xor(&mut self.result, &self.before);
	}
}

/// The permutation (RFC 9106 section 3.6) of the sixteen numbers at these places: a BLAKE2b round, with products in
/// place of the message.
#[inline(always)]
fn permute(block: &mut Block, places: [usize; 16]) {
	let mut v = places.map(|place| block[place]);
	for positions in MIXINGS {
		mix_products(&mut v, positions);
	}
	for (place, number) in places.into_iter().zip(&v) {
		block[place] = *number;
	}
}

#[inline(always)]
fn mix_products(v: &mut [u64; 16], [a, b, c, d]: [usize; 4]) {
	v[a] = add_with_product(v[a], v[b]);
	v[d] = (v[d] ^ v[a]).rotate_right(32);
	v[c] = add_with_product(v[c], v[d]);
	v[b] = (v[b] ^ v[c]).rotate_right(24);
	v[a] = add_with_product(v[a], v[b]);
	v[d] = (v[d] ^ v[a]).rotate_right(16);
	v[c] = add_with_product(v[c], v[d]);
	v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// The sum, and twice the product of the low halves.
#[inline(always)]
fn add_with_product(a: u64, b: u64) -> u64 {
	let product = u64::from(a as u32) * u64::from(b as u32);
	a.wrapping_add(b).wrapping_add(product << 1)
}

#[cfg(test)]
mod tests;
