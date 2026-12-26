//! No type that holds a secret shows it in its debug form.

use std::fmt::Debug;

use black_crypt::Secret;
use black_crypt::aead::Key;
use black_crypt::argon2id::{Extras, Passphrase};
use black_crypt::blake2b::Blake2b;

const BYTE: u8 = 0xc7;

#[track_caller]
fn check(name: &str, value: &dyn Debug) {
	for form in [format!("{value:?}"), format!("{value:#?}"), format!("{value:x?}"), format!("{value:X?}")] {
		assert!(form.contains(name), "{form} doesn't name its type");
		for shown in ["199", "c7", "C7"] {
			assert!(!form.contains(shown), "{form} shows its content");
		}
	}
}

#[test]
fn debug_forms_show_no_content() {
	check("Secret", &Secret::new(&[BYTE; 32]));
	check("Key", &Key::new(&[BYTE; 32]));
	check("Passphrase", &Passphrase::new(vec![BYTE; 32]));
	check("Extras", &Extras { secret: &[BYTE; 32], associated: &[] });
	check("Blake2b", &Blake2b::<32>::keyed(&[BYTE; 32]));
}
