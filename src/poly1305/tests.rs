//! Vectors for Poly1305 alone: RFC 8439's, and more at the edges of the reduction.

use super::*;
use crate::hex;
use crate::secret::wipes;

/// The tag of a message that isn't padded: a short last piece has its 1 right after its own bytes.
fn authenticate(key: &str, message: &[u8]) -> [u8; BLOCK] {
	let mut authenticator = Poly1305::new();
	authenticator.set_key(&hex::array(key));
	let (blocks, rest) = message.as_chunks();
	for block in blocks {
		authenticator.block(block, 1);
	}
	if !rest.is_empty() {
		let mut last = [0; BLOCK];
		last[..rest.len()].copy_from_slice(rest);
		last[rest.len()] = 1;
		authenticator.block(&last, 0);
	}
	finish(&authenticator)
}

fn finish(authenticator: &Poly1305) -> [u8; BLOCK] {
	let mut tag = [0; BLOCK];
	authenticator.finish(&mut tag);
	tag
}

#[track_caller]
fn check(key: &str, message: &[u8], tag: &str) {
	assert_eq!(authenticate(key, message), hex::array(tag), "key {key}");
}

const F: &str = "ffffffffffffffffffffffffffffffff";
const ZERO: &str = "00000000000000000000000000000000";

#[test]
fn the_example() {
	// Section 2.5.2.
	check("85d6be7857556d337f4452fe42d506a8 0103808afb0db2fd4abff6af4149f51b", b"Cryptographic Forum Research Group", "a8061dc1305136c6c22b8baf0c0127a9");
}

#[test]
fn appendix_a3() {
	let s = "36e5f6b5c5e06070f0efca96227a863e";
	check(&format!("{ZERO}{ZERO}"), &[0; 64], ZERO);
	check(&format!("{ZERO}{s}"), hex::IETF_NOTICE, s);
	check(&format!("{s}{ZERO}"), hex::IETF_NOTICE, "f3477e7cd95417af89a6b8794c310cf0");
	check("1c9240a5eb55d38af333888604f6b5f0 473917c1402b80099dca5cbc207075c0", hex::JABBERWOCKY, "4541669a7eaaee61e708dc7cbcc5eb62");

	let one = "01000000000000000000000000000000";
	let two = "02000000000000000000000000000000";
	let two_limbs = "01000000000000000400000000000000";
	for (number, r, s, data, tag) in [
		(5, two, ZERO, F, "03000000000000000000000000000000"),
		(6, two, F, two, "03000000000000000000000000000000"),
		(7, one, ZERO, "ffffffffffffffffffffffffffffffff f0ffffffffffffffffffffffffffffff 11000000000000000000000000000000", "05000000000000000000000000000000"),
		(8, one, ZERO, "ffffffffffffffffffffffffffffffff fbfefefefefefefefefefefefefefefe 01010101010101010101010101010101", ZERO),
		(9, two, ZERO, "fdffffffffffffffffffffffffffffff", "faffffffffffffffffffffffffffffff"),
		(
			10,
			two_limbs,
			ZERO,
			"e33594d7505e43b90000000000000000 3394d7505e4379cd0100000000000000 00000000000000000000000000000000 01000000000000000000000000000000",
			"14000000000000005500000000000000",
		),
		(
			11,
			two_limbs,
			ZERO,
			"e33594d7505e43b90000000000000000 3394d7505e4379cd0100000000000000 00000000000000000000000000000000",
			"13000000000000000000000000000000",
		),
	] {
		assert_eq!(authenticate(&format!("{r}{s}"), &hex::bytes(data)), hex::array(tag), "vector {number}");
	}
}

#[test]
fn edges_of_the_reduction() {
	// Computed with `openssl mac`.
	let one = "01000000000000000000000000000000";
	for (r, s, data, tag) in [
		(one, ZERO, format!("faffffffffffffffffffffffffffffff{ZERO}{ZERO}"), "faffffffffffffffffffffffffffffff"),
		(one, ZERO, format!("fbffffffffffffffffffffffffffffff{ZERO}{ZERO}"), ZERO),
		(one, ZERO, format!("{F}{ZERO}{ZERO}"), "04000000000000000000000000000000"),
		(one, ZERO, "07".to_owned(), "07010000000000000000000000000000"),
		(one, F, format!("02000000000000000000000000000000{ZERO}{ZERO}{ZERO}"), "06000000000000000000000000000000"),
		// By hand: 4 * (2^129 - 1) is 2^131 - 4, and 2^131 is 10. Folding it back carries all the way into the top limb.
		("04000000000000000000000000000000", ZERO, F.to_owned(), "06000000000000000000000000000000"),
		(F, F, format!("{F}{F}"), "5400801f3f00204f3900c07e330060ae"),
	] {
		assert_eq!(authenticate(&format!("{r}{s}"), &hex::bytes(&data)), hex::array(tag), "r {r}, s {s}, data {data}");
	}
}

#[test]
fn padding_is_zeros_up_to_a_whole_block() {
	let key = "85d6be7857556d337f4452fe42d506a8 0103808afb0db2fd4abff6af4149f51b";
	for length in [0, 1, 15, 16, 17, 32] {
		let mut padded = vec![9; length];
		let mut authenticator = Poly1305::new();
		authenticator.set_key(&hex::array(key));
		authenticator.update_padded(&padded);
		padded.resize(length.next_multiple_of(16), 0);
		assert_eq!(finish(&authenticator), authenticate(key, &padded), "{length} bytes");
	}
}

#[test]
fn a_dropped_authenticator_is_wiped() {
	wipes::check_drop(Box::new(Poly1305::new()), |authenticator| {
		vec![wipes::place(&authenticator.multiplier), wipes::place(&authenticator.addend), wipes::place(&authenticator.accumulator)]
	});
}
