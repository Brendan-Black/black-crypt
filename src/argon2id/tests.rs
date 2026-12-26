//! What can only be seen from inside: the table after each pass, the limits that no test can afford to reach, the wiping.

use super::*;
use crate::hex;
use crate::secret::wipes;

/// RFC 9106 section 5.3's inputs, with the first digest.
fn rfc() -> (Table, Secret<MAX_OUTPUT>) {
	let costs = Costs::new(32, 3, 4).unwrap();
	let extras = Extras { secret: &[3; 8], associated: &[4; 12] };
	let mut digest = Secret::zeroed();
	first_digest(&mut digest, 32, &Passphrase::new(vec![1; 32]), Salt::new(&[2; 16]).unwrap(), costs, extras);
	(Table::allocate(costs).unwrap(), digest)
}

#[test]
fn the_rfcs_example_step_by_step() {
	let (mut table, digest) = rfc();
	let expected = "2889de487eb42ae500c0007ed9252f1069eadec40d5765b485de6dc2437a67b8546a2f0acc1a0882db8fcf74714b472e94df421a5da1112ffa11434370a1e997";
	assert_eq!(*digest.as_bytes(), hex::array(expected));

	table.start(&digest);
	for (pass, first, last) in [
		(
			0,
			[0x6b2e09f10671bd43, 0xf69f5c27918a21be, 0xdea7810ea41290e1, 0x6787f7171870f893],
			[0x377fa81666dc7f2b, 0x50e586398a9c39c8, 0x6f732732a550924a, 0x81f88b28683ea8e5],
		),
		(
			1,
			[0x3653ec9d01583df9, 0x69ef53a72d1e1fd3, 0x35635631744ab54f, 0x599512e96a37ab6e],
			[0x4d4b435cea35caa6, 0xc582210d99ad1359, 0xd087971b36fd6d77, 0xa55222a93754c692],
		),
		(
			2,
			[0x942363968ce597a4, 0xa22448c0bdad5760, 0xa5f80662b6fa8748, 0xa0f9b9ce392f719f],
			[0xd723359b485f509b, 0xcb78824f42375111, 0x35bc8cc6e83b1875, 0x0b012846a40f346a],
		),
	] {
		table.fill(pass);
		assert_eq!(table.blocks[0][..4], first, "block 0 after pass {pass}");
		assert_eq!(table.blocks[31][124..], last, "block 31 after pass {pass}");
	}
	let mut output = [0; 32];
	table.finish(&mut output);
	assert_eq!(output, hex::array("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));
}

#[test]
fn a_filled_table_is_wiped() {
	let (mut table, digest) = rfc();
	table.start(&digest);
	table.fill(0);
	assert!(table.blocks.iter().all(|block| *block != ZERO));
	assert!(table.mixer.result != ZERO && table.mixer.before != ZERO);
	table.wipe();
	assert!(table.blocks.iter().all(|block| *block == ZERO));
	assert!(table.mixer.result == ZERO && table.mixer.before == ZERO);
}

#[test]
fn a_passphrase_is_wiped_beyond_its_length() {
	let mut bytes = Vec::with_capacity(64);
	bytes.extend_from_slice(b"correct horse battery staple");
	bytes.truncate(7);
	let mut passphrase = Passphrase::new(bytes);
	passphrase.wipe();
	assert_eq!(passphrase.0, [0; 64]);
}

/// Inputs of 4 GiB are too much for a test, so this asks the check itself.
#[test]
fn input_lengths_fit_32_bits() {
	for limits in [0..=MAX_INPUT, SALT_LENGTH] {
		let high = u64::from(u32::MAX);
		assert_eq!(check(Parameter::PassphraseLength, high - 1, limits.clone()), Ok(()));
		assert_eq!(check(Parameter::PassphraseLength, high, limits.clone()), Ok(()));
		let expected = OutOfRange { parameter: Parameter::PassphraseLength, value: high + 1, low: *limits.start(), high };
		assert_eq!(check(Parameter::PassphraseLength, high + 1, limits), Err(expected));
	}
}

#[test]
fn a_dropped_passphrase_is_wiped() {
	wipes::check_drop(Box::new(Passphrase::new(vec![7; 28])), |passphrase| vec![wipes::place(&passphrase.0)]);
}

#[test]
fn a_dropped_table_is_wiped() {
	wipes::check_drop(Box::new(rfc().0), |table| {
		vec![wipes::place(table.blocks.as_flattened()), wipes::place(&table.mixer.result), wipes::place(&table.mixer.before)]
	});
}
