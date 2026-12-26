//! How long Argon2id takes, beside the system's `openssl` on one thread. Run by hand:
//! `cargo test --release --test speed -- --ignored --nocapture`. It prints a report and never fails for being slow.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use black_crypt::argon2id::{Costs, Passphrase, Salt, derive};

const RUNS: usize = 5;

fn least(mut run: impl FnMut()) -> Duration {
	(0..RUNS)
		.map(|_| {
			let start = Instant::now();
			run();
			start.elapsed()
		})
		.min()
		.expect("there is a run")
}

/// Its time, with starting the program; nothing if there is no openssl that can do it.
fn openssl(memory: u32, passes: u32, lanes: u32) -> Option<Duration> {
	let run = || {
		Command::new("openssl")
			.args(["kdf", "-keylen", "32", "-kdfopt", "pass:password", "-kdfopt", "salt:sixteen bytes ok", "-kdfopt", "threads:1"])
			.args(["-kdfopt", &format!("memcost:{memory}"), "-kdfopt", &format!("iter:{passes}"), "-kdfopt", &format!("lanes:{lanes}"), "ARGON2ID"])
			.stdout(Stdio::null())
			.stderr(Stdio::null())
			.status()
	};
	run().is_ok_and(|status| status.success()).then(|| {
		least(|| {
			assert!(run().is_ok_and(|status| status.success()), "openssl worked just before");
		})
	})
}

#[test]
#[ignore = "run by hand, in a release build"]
fn argon2id_beside_openssl() {
	println!("least of {RUNS} runs\n memory  passes  lanes      ours   openssl  ours / openssl");
	for (memory, passes, lanes) in [(65536, 3, 1), (65536, 3, 4), (262_144, 3, 4), (2_097_152, 1, 4)] {
		let passphrase = Passphrase::new(b"password".to_vec());
		let salt = Salt::new(b"sixteen bytes ok").unwrap();
		let costs = Costs::new(memory, passes, lanes).unwrap();
		let ours = least(|| {
			derive::<32>(&passphrase, salt, costs).unwrap();
		});
		let theirs = openssl(memory, passes, lanes)
			.map_or("absent".to_owned(), |time| format!("{:>6.0} ms  {:.2}", time.as_secs_f64() * 1000.0, ours.as_secs_f64() / time.as_secs_f64()));
		println!("{:>4} MiB {passes:>7} {lanes:>6} {:>6.0} ms {theirs}", memory / 1024, ours.as_secs_f64() * 1000.0);
	}
}
