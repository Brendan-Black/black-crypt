//! ChaCha20-Poly1305 through its public face: RFC 8439's vectors, and what [`open`] refuses.

use black_crypt::aead::{Key, Nonce, OpenError, Tag, open, seal};
use black_crypt::blake2b::Blake2b;

#[path = "../src/hex.rs"]
#[expect(dead_code, reason = "each test file uses only some of it")]
mod hex;

/// Lengths around the sizes of Poly1305's blocks, ChaCha20's, and a few of the latter.
const LENGTHS: [usize; 14] = [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257];

/// Bytes that look random and are the same in every run.
fn noise(label: &str, length: usize) -> Vec<u8> {
	(0u32..)
		.flat_map(|block| {
			let mut hash = Blake2b::<64>::new();
			hash.update(&block.to_le_bytes());
			hash.update(label.as_bytes());
			hash.finish()
		})
		.take(length)
		.collect()
}

#[track_caller]
fn check_vector(key: &str, nonce: &str, associated: &str, plaintext: &[u8], ciphertext: &str, tag: &str) {
	let key = Key::new(&hex::array(key));
	let nonce = Nonce::new(hex::array(nonce));
	let associated = hex::bytes(associated);
	let mut text = plaintext.to_vec();
	let sealed = seal(&key, &nonce, &associated, &mut text).expect("the message is short");
	assert_eq!(text, hex::bytes(ciphertext));
	assert_eq!(*sealed.as_bytes(), hex::array(tag));
	open(&key, &nonce, &associated, &mut text, &Tag::new(hex::array(tag))).expect("the tag is right");
	assert_eq!(text, plaintext);
}

#[test]
fn the_rfcs_example() {
	// Section 2.8.2.
	check_vector(
		"80818283848586878889 8a8b8c8d8e8f 909192939495969798999a9b9c9d9e9f",
		"070000004041424344454647",
		"50515253c0c1c2c3c4c5c6c7",
		b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
		"
		d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6 3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36
		92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc 3ff4def08e4b7a9de576d26586cec64b 6116",
		"1ae10b594f09e26a7e902ecbd0600691",
	);
}

#[test]
fn the_rfcs_decryption() {
	// Appendix A.5.
	let plaintext = "Internet-Drafts are draft documents valid for a maximum of six months and may be updated, replaced, or obsoleted by \
		other documents at any time. It is inappropriate to use Internet-Drafts as reference material or to cite them other than as \
		/\u{201c}work in progress./\u{201d}";
	check_vector(
		"1c9240a5eb55d38af333888604f6b5f0 473917c1402b80099dca5cbc207075c0",
		"000000000102030405060708",
		"f33388860000000000004e91",
		plaintext.as_bytes(),
		"
		64 a0 86 15 75 86 1a f4 60 f0 62 c7 9b e6 43 bd
		5e 80 5c fd 34 5c f3 89 f1 08 67 0a c7 6c 8c b2
		4c 6c fc 18 75 5d 43 ee a0 9e e9 4e 38 2d 26 b0
		bd b7 b7 3c 32 1b 01 00 d4 f0 3b 7f 35 58 94 cf
		33 2f 83 0e 71 0b 97 ce 98 c8 a8 4a bd 0b 94 81
		14 ad 17 6e 00 8d 33 bd 60 f9 82 b1 ff 37 c8 55
		97 97 a0 6e f4 f0 ef 61 c1 86 32 4e 2b 35 06 38
		36 06 90 7b 6a 7c 02 b0 f9 f6 15 7b 53 c8 67 e4
		b9 16 6c 76 7b 80 4d 46 a5 9b 52 16 cd e7 a4 e9
		90 40 c5 a4 04 33 22 5e e2 82 a1 b0 a0 6c 52 3e
		af 45 34 d7 f8 3f a1 15 5b 00 47 71 8c bc 54 6a
		0d 07 2b 04 b3 56 4e ea 1b 42 22 73 f5 48 27 1a
		0b b2 31 60 53 fa 76 99 19 55 eb d6 31 59 43 4e
		ce bb 4e 46 6d ae 5a 10 73 a6 72 76 27 09 7a 10
		49 e6 17 d9 1d 36 10 94 fa 68 f0 ff 77 98 71 30
		30 5b ea ba 2e da 04 df 99 7b 71 4d 6c 6f 2c 29
		a6 ad 5c b4 02 2b 02 70 9b",
		"eead9d67890cbb22392336fea1851f38",
	);
}

#[test]
fn open_undoes_seal() {
	let key = Key::new(&hex::array(&"42".repeat(32)));
	let random = noise("lengths", 40).into_iter().map(|byte| usize::from(byte) * 5);
	let lengths: Vec<usize> = LENGTHS.into_iter().chain(random).collect();
	for (i, &associated_length) in lengths.iter().enumerate() {
		for (j, &length) in lengths.iter().enumerate() {
			let nonce = Nonce::new(std::array::from_fn(|at| [i, j].get(at).map_or(0, |n| *n as u8)));
			let associated = noise("associated", associated_length);
			let plaintext = noise("plaintext", length);
			let mut text = plaintext.clone();
			let tag = seal(&key, &nonce, &associated, &mut text).unwrap();
			assert!(length < 15 || text != plaintext, "{length} bytes weren't encrypted");
			assert_eq!(open(&key, &nonce, &associated, &mut text, &tag), Ok(()), "{associated_length} and {length} bytes");
			assert_eq!(text, plaintext, "{associated_length} and {length} bytes");
		}
	}
}

/// What [`open`] is given.
#[derive(Clone)]
struct Message {
	key: [u8; 32],
	nonce: [u8; 12],
	associated: Vec<u8>,
	text: Vec<u8>,
	tag: [u8; 16],
}

impl Message {
	fn sealed() -> Self {
		let (key, nonce, associated) = ([7; 32], [9; 12], noise("header", 21));
		let mut text = noise("body", 70);
		let tag = *seal(&Key::new(&key), &Nonce::new(nonce), &associated, &mut text).expect("the message is short").as_bytes();
		Message { key, nonce, associated, text, tag }
	}

	/// Opens it, and checks that a refusal leaves the text alone.
	fn open(&self) -> Result<(), OpenError> {
		let mut text = self.text.clone();
		let result = open(&Key::new(&self.key), &Nonce::new(self.nonce), &self.associated, &mut text, &Tag::new(self.tag));
		assert!(result.is_ok() || text == self.text, "a failed open changed the buffer");
		result
	}
}

#[test]
fn one_flipped_bit_is_refused_wherever_it_is() {
	let good = Message::sealed();
	assert_eq!(good.open(), Ok(()));
	let parts: [fn(&mut Message) -> &mut [u8]; 5] = [|m| &mut m.key, |m| &mut m.nonce, |m| &mut m.associated, |m| &mut m.text, |m| &mut m.tag];
	for (number, part) in parts.into_iter().enumerate() {
		for bit in 0..part(&mut good.clone()).len() * 8 {
			let mut bad = good.clone();
			part(&mut bad)[bit / 8] ^= 1 << (bit % 8);
			assert_eq!(bad.open(), Err(OpenError::Failed), "part {number}, bit {bit}");
		}
	}
}

#[test]
fn a_changed_length_is_refused() {
	let good = Message::sealed();
	let changes: [fn(&mut Message); 6] = [
		|m| m.text.truncate(m.text.len() - 1),
		|m| m.text.push(0),
		|m| m.associated.truncate(m.associated.len() - 1),
		|m| m.associated.push(0),
		|m| m.text.clear(),
		|m| m.associated.clear(),
	];
	for (number, change) in changes.into_iter().enumerate() {
		let mut bad = good.clone();
		change(&mut bad);
		assert_eq!(bad.open(), Err(OpenError::Failed), "change {number}");
	}
}

#[test]
fn an_empty_message_is_still_authenticated() {
	let key = Key::new(&[1; 32]);
	let nonce = Nonce::new([2; 12]);
	let tag = seal(&key, &nonce, b"", &mut []).unwrap();
	assert_eq!(open(&key, &nonce, b"", &mut [], &tag), Ok(()));
	assert_eq!(open(&key, &nonce, b"x", &mut [], &tag), Err(OpenError::Failed));
	assert_eq!(open(&key, &nonce, b"", &mut [], &Tag::new([0; 16])), Err(OpenError::Failed));
}
