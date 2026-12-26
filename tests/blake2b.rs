//! BLAKE2b's digests, against RFC 7693 and `b2sum`.

use black_crypt::blake2b::Blake2b;

#[path = "../src/hex.rs"]
#[expect(dead_code, reason = "each test file uses only some of it")]
mod hex;

fn hash<const N: usize>(data: &[u8]) -> [u8; N] {
	let mut hash = Blake2b::new();
	hash.update(data);
	hash.finish()
}

#[test]
fn digests() {
	for (data, digest) in [
		// RFC 7693 Appendix A.
		(b"abc".as_slice(), "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"),
		// The rest from `b2sum`.
		(b"", "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"),
		(&[0; 128], "865939e120e6805438478841afb739ae4250cf372653078a065cdcfffca4caf798e6d462b65d658fc165782640eded70963449ae1500fb0f24981d7727e22c41"),
		(&[0; 129], "a60edba343e7a6933c14d203d2e535f35e6deb6c8a4f8e624c1a6f6e2612860447cb4c37e5aa11bcf03b7c3eea7228eb8b998f922794f2d1b8f2dc63f03bd3fa"),
	] {
		assert_eq!(hash::<64>(data), hex::array(digest), "{} bytes", data.len());
	}
}

#[test]
fn a_shorter_digest() {
	assert_eq!(hash::<32>(b"abc"), hex::array("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"));
}

#[test]
fn a_keyed_digest() {
	let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
	let expected = "8abfd10fed4a3af54cd4fd43bb8615673e0963603ea59db7ac315c42b382ca98";
	let mut hash = Blake2b::<32>::keyed(&key);
	hash.update(b"abc");
	assert_eq!(hash.finish(), hex::array(expected));

	let mut hash = Blake2b::<32>::keyed(&key);
	hash.update(b"abc");
	assert_eq!(*hash.finish_secret().as_bytes(), hex::array(expected));
}

#[test]
fn pieces_of_every_size() {
	let data: [u8; 1000] = std::array::from_fn(|i| (i * i / 7) as u8);
	let key = [5; 64];
	let mut whole = Blake2b::<64>::keyed(&key);
	whole.update(&data);
	let whole = whole.finish();
	for size in 1..=129 {
		let mut pieces = Blake2b::<64>::new();
		let mut keyed = Blake2b::<64>::keyed(&key);
		for piece in data.chunks(size) {
			pieces.update(piece);
			keyed.update(piece);
		}
		assert_eq!(pieces.finish(), hash(&data), "pieces of {size}");
		assert_eq!(keyed.finish(), whole, "pieces of {size}, with a key");
	}
}
