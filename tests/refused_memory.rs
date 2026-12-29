//! Every request for memory that a derivation makes can be refused, and each refusal is an error, not an abort.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr;

use black_crypt::Secret;
use black_crypt::argon2id::{self, Costs, DeriveError, Passphrase, Salt};

thread_local! {
	/// How many requests of this thread are still granted; `None` grants them all.
	static GRANTED: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The system's allocator, which refuses one request when told to.
struct Refusing;

// SAFETY: every request goes to the system's allocator unchanged, or gives null, which `GlobalAlloc` allows.
#[expect(unsafe_code, reason = "a global allocator is an unsafe trait: this test needs one to refuse a request, and it only hands on to the system's")]
unsafe impl GlobalAlloc for Refusing {
	unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
		match GRANTED.get() {
			Some(0) => {
				GRANTED.set(None);
				return ptr::null_mut();
			}
			Some(left) => GRANTED.set(Some(left - 1)),
			None => {}
		}
		// SAFETY: the caller keeps `alloc`'s promises, and they are the same here.
		unsafe { System.alloc(layout) }
	}

	unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
		// SAFETY: `alloc` got `memory` from the system's allocator with this layout.
		unsafe { System.dealloc(memory, layout) }
	}
}

#[global_allocator]
static ALLOCATOR: Refusing = Refusing;

/// The table, the first digest and the output.
const REQUESTS: usize = 3;

#[test]
fn each_request_can_be_refused() {
	let passphrase = Passphrase::new(b"correct horse".to_vec());
	let costs = Costs::new(64, 1, 1).unwrap();
	let derive = |granted| -> (Result<Secret<32>, DeriveError>, Option<usize>) {
		GRANTED.set(Some(granted));
		let result = argon2id::derive(&passphrase, Salt::new(b"sixteen bytes ok").unwrap(), costs);
		(result, GRANTED.replace(None))
	};
	for granted in 0..REQUESTS {
		assert_eq!(derive(granted).0.err(), Some(DeriveError::NotEnoughMemory { kib: 64 }), "request {granted}");
	}
	let (result, left) = derive(REQUESTS);
	assert!(result.is_ok());
	assert_eq!(left, Some(0), "a derivation makes {REQUESTS} requests, all tried above");
}
