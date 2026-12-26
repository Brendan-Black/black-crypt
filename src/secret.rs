use std::fmt;
use std::hint::black_box;

/// `N` secret bytes, in one heap allocation that is overwritten with zeros when this is dropped.
/// The [crate documentation](crate) says what that can't do.
pub struct Secret<const N: usize>(Box<[u8; N]>);

impl<const N: usize> Secret<N> {
	/// Copies the bytes. The caller's copy is the caller's to overwrite.
	pub fn new(bytes: &[u8; N]) -> Self {
		let mut secret = Self::zeroed();
		secret.0.copy_from_slice(bytes);
		secret
	}

	pub fn as_bytes(&self) -> &[u8; N] {
		&self.0
	}

	/// All zeros, to be filled in place through [`Secret::as_mut_bytes`], so that the secret is never anywhere else.
	pub(crate) fn zeroed() -> Self {
		Secret(Box::new([0; N]))
	}

	/// [`Secret::zeroed`], or `None` when the memory is refused.
	pub(crate) fn try_zeroed() -> Option<Self> {
		let mut bytes = Vec::new();
		bytes.try_reserve_exact(N).ok()?;
		bytes.resize(N, 0);
		// The slice is N bytes long, so this always converts.
		bytes.into_boxed_slice().try_into().ok().map(Secret)
	}

	pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8; N] {
		&mut self.0
	}
}

impl<const N: usize> Drop for Secret<N> {
	fn drop(&mut self) {
		wipe(self.0.as_mut_slice());
	}
}

impl<const N: usize> fmt::Debug for Secret<N> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		redacted(f, "Secret")
	}
}

/// The debug form of a type that holds a secret: its name and nothing else.
pub(crate) fn redacted(f: &mut fmt::Formatter<'_>, name: &str) -> fmt::Result {
	write!(f, "{name}(redacted)")
}

/// Whether two values are the same, taking the same time wherever they differ. Use it for anything
/// an attacker may have supplied one side of: a tag, a check value.
///
/// Every byte is looked at, the differences are gathered into one value, and only that is tested.
#[must_use]
pub fn equal<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
	let mut difference = 0;
	for (x, y) in a.iter().zip(b) {
		difference |= x ^ y;
	}
	// The barrier keeps the compiler from turning the loop back into one that stops early.
	black_box(difference) == 0
}

/// Overwrites with zeros. The barrier makes the compiler take the zeros as used, so it has no reason to drop the writes.
pub(crate) fn wipe<T: Copy + Default>(values: &mut [T]) {
	values.fill(T::default());
	#[cfg(test)]
	wipes::record(values);
	black_box(values);
}

/// Which memory was wiped, so that a test can see that dropping a value wipes it: safe code can't look at the memory of
/// a value that is gone.
#[cfg(test)]
pub(crate) mod wipes {
	use std::cell::RefCell;
	use std::ops::Range;

	thread_local! {
		static WIPED: RefCell<Vec<Range<usize>>> = const { RefCell::new(Vec::new()) };
	}

	/// The addresses that values take up.
	pub(crate) fn place<T>(values: &[T]) -> Range<usize> {
		let range = values.as_ptr_range();
		range.start as usize..range.end as usize
	}

	pub(super) fn record<T>(values: &[T]) {
		WIPED.with_borrow_mut(|wiped| wiped.push(place(values)));
	}

	/// Takes the places of a value's secrets, drops it, and checks that they were wiped where they were. The value is made
	/// in a box, so that it doesn't move after its places are taken.
	#[track_caller]
	pub(crate) fn check_drop<T>(value: Box<T>, places: impl Fn(&T) -> Vec<Range<usize>>) {
		let places = places(&value);
		WIPED.with_borrow_mut(Vec::clear);
		drop(value);
		let wiped = WIPED.take();
		for place in places {
			assert!(!place.is_empty() && wiped.contains(&place), "{} bytes weren't wiped", place.len());
		}
	}
}

/// Writes a number little-endian, as many bytes as there are places for. The number is used up, and never made into an
/// array of bytes, which would be one more copy on the stack.
pub(crate) fn write_bytes(number: &mut u64, bytes: &mut [u8]) {
	for byte in bytes {
		*byte = *number as u8;
		*number >>= 8;
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn equal_sees_a_difference_in_every_bit() {
		let a: [u8; 16] = std::array::from_fn(|i| i as u8 * 17);
		assert!(equal(&a, &a.clone()));
		for bit in 0..128 {
			let mut b = a;
			b[bit / 8] ^= 1 << (bit % 8);
			assert!(!equal(&a, &b), "bit {bit}");
		}
	}

	#[test]
	fn equal_does_not_let_two_differences_cancel() {
		assert!(!equal(&[1, 1], &[0, 0]));
		assert!(!equal(&[0xff, 1], &[0, 0]));
	}

	#[test]
	fn a_dropped_secret_is_wiped() {
		wipes::check_drop(Box::new(Secret::new(&[7; 40])), |secret| vec![wipes::place(secret.as_bytes())]);
	}

	#[test]
	fn numbers_are_written_little_endian() {
		let mut bytes = [0; 8];
		write_bytes(&mut 0x0102_0304_0506_0708, &mut bytes);
		assert_eq!(bytes, [8, 7, 6, 5, 4, 3, 2, 1]);
		let mut bytes = [0; 3];
		write_bytes(&mut 0x0102_0304_0506_0708, &mut bytes);
		assert_eq!(bytes, [8, 7, 6]);
	}

	#[test]
	fn wipe_leaves_only_zeros() {
		let mut bytes = [7u8; 100];
		wipe(&mut bytes);
		assert_eq!(bytes, [0; 100]);
	}
}
