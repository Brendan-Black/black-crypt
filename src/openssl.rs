//! Random inputs, compared with what the system's `openssl` (3.2 or later) makes of them. Run by hand:
//! `cargo test --lib openssl -- --ignored --nocapture`. Skipped where there is no such `openssl`.

use std::io::{ErrorKind, Write};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::argon2id::{Costs, Extras, Passphrase, Salt, derive_with};
use crate::blake2b::{Blake2b, Hasher};
use crate::hex;
use crate::poly1305::Poly1305;

const CASES: u32 = 500;

/// Different in every run. A failed assertion shows its inputs, so nothing needs to be repeatable.
struct Random {
	seed: u128,
	count: u64,
}

impl Random {
	fn new() -> Self {
		Random { seed: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(), count: 0 }
	}

	fn number(&mut self, low: usize, high: usize) -> usize {
		self.count += 1;
		let mut hash = Blake2b::<8>::keyed(&self.seed.to_le_bytes());
		hash.update(&self.count.to_le_bytes());
		low + u64::from_le_bytes(hash.finish()) as usize % (high - low + 1)
	}

	fn bytes(&mut self, low: usize, high: usize) -> Vec<u8> {
		(0..self.number(low, high)).map(|_| self.number(0, 255) as u8).collect()
	}
}

fn to_hex(bytes: &[u8]) -> String {
	bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What openssl prints, given the arguments and some input. Its hexadecimal has colons, or capitals, or neither.
fn openssl(arguments: &[String], input: &[u8]) -> Vec<u8> {
	let mut child = Command::new("openssl").args(arguments).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
	child.stdin.take().unwrap().write_all(input).unwrap();
	let output = child.wait_with_output().unwrap();
	assert!(output.status.success(), "openssl {arguments:?}: {}", output.status);
	hex::bytes(&String::from_utf8(output.stdout).unwrap())
}

/// Whether there is an openssl that has the algorithm. Says so if there isn't.
fn has(list: &str, algorithm: &str) -> bool {
	let found = match Command::new("openssl").args(["list", list]).output() {
		Ok(output) => String::from_utf8_lossy(&output.stdout).contains(algorithm),
		Err(error) if error.kind() == ErrorKind::NotFound => false,
		Err(error) => panic!("couldn't run openssl: {error}"),
	};
	if !found {
		println!("skipped: no openssl with {algorithm}");
	}
	found
}

#[test]
#[ignore = "run by hand"]
fn argon2id_agrees_with_openssl() {
	fn compare<const N: usize>(random: &mut Random) {
		let lanes = random.number(1, 5);
		let memory = random.number(8 * lanes, 3000);
		let passes = random.number(1, 4);
		let (passphrase, salt) = (random.bytes(0, 200), random.bytes(8, 200));
		let (secret, associated) = (random.bytes(0, 64), random.bytes(0, 200));
		let mut arguments = vec!["kdf".to_owned(), "-keylen".to_owned(), N.to_string()];
		for option in [
			format!("hexpass:{}", to_hex(&passphrase)),
			format!("hexsalt:{}", to_hex(&salt)),
			format!("hexsecret:{}", to_hex(&secret)),
			format!("hexad:{}", to_hex(&associated)),
			format!("memcost:{memory}"),
			format!("iter:{passes}"),
			format!("lanes:{lanes}"),
			"threads:1".to_owned(),
		] {
			arguments.extend(["-kdfopt".to_owned(), option]);
		}
		arguments.push("ARGON2ID".to_owned());
		let costs = Costs::new(memory as u32, passes as u32, lanes as u32).unwrap();
		let extras = Extras { secret: &secret, associated: &associated };
		let ours = derive_with::<N>(&Passphrase::new(passphrase), Salt::new(&salt).unwrap(), costs, extras).unwrap();
		assert_eq!(ours.as_bytes().as_slice(), openssl(&arguments, &[]), "openssl {arguments:?}");
	}
	if !has("-kdf-algorithms", "ARGON2ID") {
		return;
	}
	let mut random = Random::new();
	for _ in 0..CASES / 10 {
		compare::<4>(&mut random);
		compare::<31>(&mut random);
		compare::<32>(&mut random);
		compare::<63>(&mut random);
		compare::<64>(&mut random);
		compare::<65>(&mut random);
		compare::<96>(&mut random);
		compare::<97>(&mut random);
		compare::<200>(&mut random);
		compare::<1024>(&mut random);
	}
}

fn mac_arguments(name: &str, options: &[String]) -> Vec<String> {
	let options = options.iter().flat_map(|option| ["-macopt".to_owned(), option.clone()]);
	["mac".to_owned()].into_iter().chain(options).chain([name.to_owned()]).collect()
}

#[test]
#[ignore = "run by hand"]
fn keyed_blake2b_agrees_with_openssl() {
	if !has("-mac-algorithms", "BLAKE2BMAC") {
		return;
	}
	let mut random = Random::new();
	for _ in 0..CASES {
		let (length, key, data) = (random.number(1, 64), random.bytes(1, 64), random.bytes(0, 600));
		let mut hasher = Hasher::new(length);
		hasher.set_key(&key);
		hasher.update(&data);
		let mut ours = vec![0; length];
		hasher.finish(&mut ours);
		let arguments = mac_arguments("BLAKE2BMAC", &[format!("hexkey:{}", to_hex(&key)), format!("size:{length}")]);
		assert_eq!(ours, openssl(&arguments, &data), "openssl {arguments:?} of {}", to_hex(&data));
	}
}

#[test]
#[ignore = "run by hand"]
fn poly1305_agrees_with_openssl() {
	if !has("-mac-algorithms", "POLY1305") {
		return;
	}
	let mut random = Random::new();
	for case in 0..CASES {
		let mut key = random.bytes(32, 32);
		let mut data = random.bytes(0, 40);
		data.resize(data.len() * 16, 0xff);
		if case % 2 == 0 {
			// Large numbers everywhere, for the carries.
			key.fill(0xff);
			key[random.number(0, 31)] = random.number(0, 255) as u8;
		}
		let mut authenticator = Poly1305::new();
		authenticator.set_key(key.as_slice().try_into().unwrap());
		authenticator.update_padded(&data);
		let arguments = mac_arguments("POLY1305", &[format!("hexkey:{}", to_hex(&key))]);
		let mut ours = [0; 16];
		authenticator.finish(&mut ours);
		assert_eq!(ours.as_slice(), openssl(&arguments, &data), "openssl {arguments:?} of {}", to_hex(&data));
	}
}
