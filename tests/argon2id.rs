//! Argon2id's vectors and limits.

use black_crypt::argon2id::{Costs, DeriveError, Extras, OutOfRange, Parameter, Passphrase, Salt, derive, derive_with};

#[path = "../src/hex.rs"]
#[expect(dead_code, reason = "each test file uses only some of it")]
mod hex;

const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

fn salt() -> Salt<'static> {
	Salt::new(&SALT).expect("16 bytes are enough")
}

#[test]
fn the_rfcs_example() {
	// RFC 9106 section 5.3.
	let passphrase = Passphrase::new(vec![1; 32]);
	let extras = Extras { secret: &[3; 8], associated: &[4; 12] };
	let output = derive_with::<32>(&passphrase, Salt::new(&[2; 16]).unwrap(), Costs::new(32, 3, 4).unwrap(), extras).unwrap();
	assert_eq!(*output.as_bytes(), hex::array("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));
}

#[track_caller]
fn check<const N: usize>(memory: u32, passes: u32, lanes: u32, expected: &str) {
	let output = derive::<N>(&Passphrase::new(b"password".to_vec()), salt(), Costs::new(memory, passes, lanes).expect("the costs are allowed"))
		.expect("the memory is there");
	assert_eq!(*output.as_bytes(), hex::array(expected));
}

#[test]
fn outputs() {
	// Computed with `openssl kdf`.
	check::<4>(64, 1, 1, "41c0c897");
	check::<32>(64, 1, 1, "9c493022877348e034719bce110c99301e5d4d16acacc6a829000ff2044b1b0c");
	check::<65>(64, 1, 1, "bb5e58c74c1e5b141e5ade3f8fdbbdd48bdfb65cc8a5dd7334394d4d5351d997 50cab92c126f5f82fca5b3a38b0074937f01f4bca01be1a72cd02c28601bbd0b4b");
	// Memory that is rounded down for the table.
	check::<32>(65, 1, 1, "37a59576f6477e60dfee118080da2323649aa7b58ec012550df077ca7dc3d10f");
	check::<32>(2111, 2, 3, "3f6fb79c1705021d7684725990ed531c5245e1c7b23e543a2dce65653a9f6afe");
	check::<4>(256, 2, 2, "e75eac56");
	check::<32>(256, 2, 2, "18ed7628c552e9ead59fcc77df5235a17c3b7f19e30b58974d479f1099ede18b");
	check::<64>(256, 2, 2, "91d51d30846698006ef423bed9b3b40e4a832a1668ed6e80fdf40f70928c3d80 79a94902c06e006dd4145cd3a8d7c64843b6d2e19987da13e791922942e7a9ec");
	check::<32>(1024, 1, 1, "fc224b9e25174c45b138824474630e16132cfffb6712bc641ca36dd6f8f99086");
	check::<32>(2100, 2, 3, "ded1389d5b9a1f3aeeca3e204e2524eff88e7d7cece3b0ba6fa24c1475d30d07");
}

#[test]
fn outputs_at_64_mib() {
	check::<32>(65536, 3, 1, "def6fd068289b9a0cf1114f8e978a2c4dab6faef377d895b9c2d59fc93fc5653");
	check::<32>(65536, 3, 4, "bd4ace85c295fb38d844e16771a9e43925282ac982c8656be55a2ef6cf20fd58");
}

#[test]
fn memory_is_hashed_as_asked_for() {
	let derive = |memory| *derive::<32>(&Passphrase::new(Vec::new()), salt(), Costs::new(memory, 1, 1).unwrap()).unwrap().as_bytes();
	// Both use 64 blocks.
	assert_ne!(derive(64), derive(65));
}

#[track_caller]
fn refused(memory: u32, passes: u32, lanes: u32, error: OutOfRange) {
	assert_eq!(Costs::new(memory, passes, lanes), Err(error));
}

#[test]
fn limits_of_the_costs() {
	const MOST: u32 = u32::MAX;
	const LANES: u32 = (1 << 24) - 1;
	for (memory, passes, lanes) in [
		(8, 1, 1),
		(9, 2, 1),
		(24, 1, 3),
		(25, 1, 3),
		(MOST, 1, 1),
		(MOST - 1, 1, 1),
		(8, MOST, 1),
		(8, MOST - 1, 1),
		(8 * LANES, 1, LANES),
		(8 * LANES, 1, LANES - 1),
	] {
		assert!(Costs::new(memory, passes, lanes).is_ok(), "{memory} KiB, {passes} passes, {lanes} lanes");
	}
	refused(7, 1, 1, OutOfRange { parameter: Parameter::Memory, value: 7, low: 8, high: u64::from(MOST) });
	refused(23, 1, 3, OutOfRange { parameter: Parameter::Memory, value: 23, low: 24, high: u64::from(MOST) });
	refused(8 * LANES - 1, 1, LANES, OutOfRange { parameter: Parameter::Memory, value: 134_217_719, low: 134_217_720, high: u64::from(MOST) });
	refused(8, 0, 1, OutOfRange { parameter: Parameter::Passes, value: 0, low: 1, high: u64::from(MOST) });
	refused(8, 1, 0, OutOfRange { parameter: Parameter::Lanes, value: 0, low: 1, high: 16_777_215 });
	refused(MOST, 1, LANES + 1, OutOfRange { parameter: Parameter::Lanes, value: 16_777_216, low: 1, high: 16_777_215 });
	refused(MOST, 1, MOST, OutOfRange { parameter: Parameter::Lanes, value: u64::from(MOST), low: 1, high: 16_777_215 });
}

#[test]
fn limits_of_the_salt() {
	let error = OutOfRange { parameter: Parameter::SaltLength, value: 7, low: 8, high: u64::from(u32::MAX) };
	assert_eq!(Salt::new(&SALT[..7]).unwrap_err(), error);
	assert!(Salt::new(&SALT[..8]).is_ok());
	assert!(Salt::new(&SALT[..9]).is_ok());
}

fn error_at<const N: usize>() -> Option<DeriveError> {
	derive::<N>(&Passphrase::new(Vec::new()), salt(), Costs::new(8, 1, 1).expect("the costs are allowed")).err()
}

#[test]
fn limits_of_the_output() {
	let error = |value| Some(DeriveError::OutOfRange(OutOfRange { parameter: Parameter::OutputLength, value, low: 4, high: 1024 }));
	assert_eq!(error_at::<3>(), error(3));
	assert_eq!(error_at::<4>(), None);
	assert_eq!(error_at::<5>(), None);
	assert_eq!(error_at::<1023>(), None);
	assert_eq!(error_at::<1024>(), None);
	assert_eq!(error_at::<1025>(), error(1025));
}

#[test]
fn an_error_names_the_parameter_and_its_limits() {
	let text = Costs::new(7, 1, 1).unwrap_err().to_string();
	for part in ["memory", "7", "8", "4294967295"] {
		assert!(text.contains(part), "{part} isn't in: {text}");
	}
}

/// Runs itself again with little address space, since a refusal to allocate can't be had otherwise.
#[cfg(target_os = "linux")]
#[test]
fn memory_that_cannot_be_had_is_an_error() {
	use std::process::Command;

	const LIMITED: &str = "BLACK_CRYPT_TEST_LIMITED";
	const NAME: &str = "memory_that_cannot_be_had_is_an_error";
	if std::env::var_os(LIMITED).is_some() {
		let costs = Costs::new(u32::MAX, 1, 1).unwrap();
		let result = derive::<32>(&Passphrase::new(Vec::new()), salt(), costs);
		assert_eq!(result.err(), Some(DeriveError::NotEnoughMemory { kib: u32::MAX }));
		return;
	}
	let child = Command::new("sh")
		.args(["-c", "ulimit -v 4194304 && exec \"$0\" --exact \"$1\""])
		.arg(std::env::current_exe().unwrap())
		.arg(NAME)
		.env(LIMITED, "1")
		.output()
		.unwrap();
	let output = String::from_utf8_lossy(&child.stdout);
	assert!(child.status.success() && output.contains("1 passed"), "{}: {output}{}", child.status, String::from_utf8_lossy(&child.stderr));
}
