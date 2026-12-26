//! RFC 8439's vectors for the parts of ChaCha20.

use super::*;
use crate::hex;
use crate::secret::wipes;

/// The key 00 01 02 ... 1f.
fn counting_key() -> [u8; 32] {
	std::array::from_fn(|i| i as u8)
}

#[test]
fn quarter_round_alone() {
	// Section 2.1.1.
	let mut state = [0; 16];
	state[..4].copy_from_slice(&[0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567]);
	quarter_round(&mut state, [0, 1, 2, 3]);
	assert_eq!(state[..4], [0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb]);
}

#[test]
fn quarter_round_on_a_state() {
	// Section 2.2.1.
	let mut state = [
		0x879531e0, 0xc5ecf37d, 0x516461b1, 0xc9a62f8a, 0x44c20ef3, 0x3390af7f, 0xd9fc690b, 0x2a5f714c, 0x53372767, 0xb00a5631, 0x974c541a, 0x359e9963, 0x5c971061,
		0x3d631689, 0x2098d9d6, 0x91dbd320,
	];
	quarter_round(&mut state, [2, 7, 8, 13]);
	let expected = [
		0x879531e0, 0xc5ecf37d, 0xbdb886dc, 0xc9a62f8a, 0x44c20ef3, 0x3390af7f, 0xd9fc690b, 0xcfacafd2, 0xe46bea80, 0xb00a5631, 0x974c541a, 0x359e9963, 0x5c971061,
		0xccc07c79, 0x2098d9d6, 0x91dbd320,
	];
	assert_eq!(state, expected);
}

#[test]
fn the_state_as_set_up() {
	// Section 2.3.2.
	let mut state = State::new();
	state.set(&counting_key(), &hex::array("000000090000004a00000000"), 1);
	let expected = [
		0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, 0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c, 0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c, 0x00000001,
		0x09000000, 0x4a000000, 0x00000000,
	];
	assert_eq!(state.0, expected);
}

#[track_caller]
fn check_block(key: &[u8; 32], nonce: &str, counter: u32, expected: &str) {
	let mut keystream = [0; BLOCK];
	block(key, &hex::array(nonce), counter, &mut keystream);
	assert_eq!(keystream, hex::array(expected));
}

#[test]
fn blocks() {
	let zero = [0; 32];
	let mut last_one = zero;
	last_one[31] = 1;
	let mut second_ff = zero;
	second_ff[1] = 0xff;
	let no_nonce = "000000000000000000000000";

	// Section 2.3.2.
	check_block(
		&counting_key(),
		"000000090000004a00000000",
		1,
		"10f1e7e4d13b5915500fdd1fa32071c4 c7d1f4c733c068030422aa9ac3d46c4e d2826446079faa0914c2d705d98b02a2 b5129cd1de164eb9cbd083e8a2503c4e",
	);
	// Appendix A.1, 1 to 5.
	check_block(
		&zero,
		no_nonce,
		0,
		"76b8e0ada0f13d90405d6ae55386bd28 bdd219b8a08ded1aa836efcc8b770dc7 da41597c5157488d7724e03fb8d84a37 6a43b8f41518a11cc387b669b2ee6586",
	);
	check_block(
		&zero,
		no_nonce,
		1,
		"9f07e7be5551387a98ba977c732d080d cb0f29a048e3656912c6533e32ee7aed 29b721769ce64e43d57133b074d839d5 31ed1f28510afb45ace10a1f4b794d6f",
	);
	check_block(
		&last_one,
		no_nonce,
		1,
		"3aeb5224ecf849929b9d828db1ced4dd 832025e8018b8160b82284f3c949aa5a 8eca00bbb4a73bdad192b5c42f73f2fd 4e273644c8b36125a64addeb006c13a0",
	);
	check_block(
		&second_ff,
		no_nonce,
		2,
		"72d54dfbf12ec44b362692df94137f32 8fea8da73990265ec1bbbea1ae9af0ca 13b25aa26cb4a648cb9b9d1be65b2c09 24a66c54d545ec1b7374f4872e99f096",
	);
	check_block(
		&zero,
		"000000000000000000000002",
		0,
		"c2c64d378cd536374ae204b9ef933fcd 1a8b2288b3dfa49672ab765b54ee27c7 8a970e0e955c14f3a88e741b97c286f7 5f8fc299e8148362fa198a39531bed6d",
	);
}

#[test]
fn one_time_keys() {
	// Sections 2.6.2 and 2.8.2, Appendix A.4 (1 to 3) and A.5: the first half of the block with the counter at 0.
	let zero = "0000000000000000000000000000000000000000000000000000000000000000";
	let one = "0000000000000000000000000000000000000000000000000000000000000001";
	let brillig = "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0";
	let eighty = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
	for (key, nonce, expected) in [
		(eighty, "000000000001020304050607", "8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646"),
		(eighty, "070000004041424344454647", "7bac2b252db447af09b67a55a4e955840ae1d6731075d9eb2a9375783ed553ff"),
		(zero, "000000000000000000000000", "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"),
		(one, "000000000000000000000002", "ecfa254f845f647473d3cb140da9e87606cb33066c447b87bc2666dde3fbb739"),
		(brillig, "000000000000000000000002", "965e3bc6f9ec7ed9560808f4d229f94b137ff275ca9b3fcbdd59deaad23310ae"),
		(brillig, "000000000102030405060708", "bdf04aa95ce4de8995b14bb6a18fecaf26478f50c054f563dbc0a21e261572aa"),
	] {
		let mut keystream = [0; BLOCK];
		block(&hex::array(key), &hex::array(nonce), 0, &mut keystream);
		assert_eq!(keystream[..32], hex::bytes(expected), "key {key}, nonce {nonce}");
	}
}

#[track_caller]
fn check_encryption(key: &[u8; 32], nonce: &str, counter: u32, plaintext: &[u8], ciphertext: &str) {
	let mut text = plaintext.to_vec();
	apply(key, &hex::array(nonce), counter, &mut text);
	assert_eq!(text, hex::bytes(ciphertext));
	apply(key, &hex::array(nonce), counter, &mut text);
	assert_eq!(text, plaintext);
}

#[test]
fn encryption() {
	// Section 2.4.2.
	check_encryption(
		&counting_key(),
		"000000000000004a00000000",
		1,
		b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
		"
		6e2e359a2568f98041ba0728dd0d6981 e97e7aec1d4360c20a27afccfd9fae0b f91b65c5524733ab8f593dabcd62b357 1639d624e65152ab8f530c359f0861d8
		07ca0dbf500d6a6156a38e088a22b65e 52bc514d16ccf806818ce91ab7793736 5af90bbf74a35be6b40b8eedf2785e42 874d",
	);
	// Appendix A.2, 1 to 3.
	check_encryption(
		&[0; 32],
		"000000000000000000000000",
		0,
		&[0; 64],
		"76b8e0ada0f13d90405d6ae55386bd28 bdd219b8a08ded1aa836efcc8b770dc7 da41597c5157488d7724e03fb8d84a37 6a43b8f41518a11cc387b669b2ee6586",
	);
	let mut key = [0; 32];
	key[31] = 1;
	check_encryption(
		&key,
		"000000000000000000000002",
		1,
		hex::IETF_NOTICE,
		"
		a3 fb f0 7d f3 fa 2f de 4f 37 6c a2 3e 82 73 70
		41 60 5d 9f 4f 4f 57 bd 8c ff 2c 1d 4b 79 55 ec
		2a 97 94 8b d3 72 29 15 c8 f3 d3 37 f7 d3 70 05
		0e 9e 96 d6 47 b7 c3 9f 56 e0 31 ca 5e b6 25 0d
		40 42 e0 27 85 ec ec fa 4b 4b b5 e8 ea d0 44 0e
		20 b6 e8 db 09 d8 81 a7 c6 13 2f 42 0e 52 79 50
		42 bd fa 77 73 d8 a9 05 14 47 b3 29 1c e1 41 1c
		68 04 65 55 2a a6 c4 05 b7 76 4d 5e 87 be a8 5a
		d0 0f 84 49 ed 8f 72 d0 d6 62 ab 05 26 91 ca 66
		42 4b c8 6d 2d f8 0e a4 1f 43 ab f9 37 d3 25 9d
		c4 b2 d0 df b4 8a 6c 91 39 dd d7 f7 69 66 e9 28
		e6 35 55 3b a7 6c 5c 87 9d 7b 35 d4 9e b2 e6 2b
		08 71 cd ac 63 89 39 e2 5e 8a 1e 0e f9 d5 28 0f
		a8 ca 32 8b 35 1c 3c 76 59 89 cb cf 3d aa 8b 6c
		cc 3a af 9f 39 79 c9 2b 37 20 fc 88 dc 95 ed 84
		a1 be 05 9c 64 99 b9 fd a2 36 e7 e8 18 b0 4b 0b
		c3 9c 1e 87 6b 19 3b fe 55 69 75 3f 88 12 8c c0
		8a aa 9b 63 d1 a1 6f 80 ef 25 54 d7 18 9c 41 1f
		58 69 ca 52 c5 b8 3f a3 6f f2 16 b9 c1 d3 00 62
		be bc fd 2d c5 bc e0 91 19 34 fd a7 9a 86 f6 e6
		98 ce d7 59 c3 ff 9b 64 77 33 8f 3d a4 f9 cd 85
		14 ea 99 82 cc af b3 41 b2 38 4d d9 02 f3 d1 ab
		7a c6 1d d2 9c 6f 21 ba 5b 86 2f 37 30 e3 7c fd
		c4 fd 80 6c 22 f2 21",
	);
	check_encryption(
		&hex::array("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0"),
		"000000000000000000000002",
		42,
		hex::JABBERWOCKY,
		"
		62 e6 34 7f 95 ed 87 a4 5f fa e7 42 6f 27 a1 df
		5f b6 91 10 04 4c 0d 73 11 8e ff a9 5b 01 e5 cf
		16 6d 3d f2 d7 21 ca f9 b2 1e 5f b1 4c 61 68 71
		fd 84 c5 4f 9d 65 b2 83 19 6c 7f e4 f6 05 53 eb
		f3 9c 64 02 c4 22 34 e3 2a 35 6b 3e 76 43 12 a6
		1a 55 32 05 57 16 ea d6 96 25 68 f8 7d 3f 3f 77
		04 c6 a8 d1 bc d1 bf 4d 50 d6 15 4b 6d a7 31 b1
		87 b5 8d fd 72 8a fa 36 75 7a 79 7a c1 88 d1",
	);
}

#[test]
fn the_last_block_there_is() {
	let mut last = [0; BLOCK];
	block(&[0; 32], &[0; 12], u32::MAX, &mut last);
	let mut text = [0; BLOCK];
	apply(&[0; 32], &[0; 12], u32::MAX, &mut text);
	assert_eq!(text, last);
}

#[test]
fn a_dropped_state_is_wiped() {
	wipes::check_drop(Box::new(State::new()), |state| vec![wipes::place(&state.0)]);
}
