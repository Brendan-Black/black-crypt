# black-crypt

Authenticated encryption, passphrase key derivation and hashing with **no dependencies** and
no `unsafe`. Works on any platform; a sibling of
[black-zlib](https://github.com/Brendan-Black/black-zlib) and black-hash.

> **This code was written from the standards and has not been independently reviewed.** It passes
> the standards' test vectors, but no cryptographer has looked at it. If you use it through gowonow
> and want your tokens in a store that has been reviewed, have gowonow hand them to a git credential
> helper (such as your system's keychain) instead of keeping them in its own encrypted file: see
> "Handing tokens to a credential helper" in gowonow's `specs/M8/token-store.md`.

| Module | What it does |
| --- | --- |
| `aead` | ChaCha20-Poly1305 (RFC 8439): `seal` encrypts a buffer where it is and gives a tag; `open` checks the tag, and only then decrypts. **Never use a nonce twice with one key** |
| `argon2id` | Argon2id, version 19 (RFC 9106): `derive` makes a key from a passphrase, a salt and `Costs` (memory, passes, lanes). Lanes are filled one after another, on the calling thread |
| `blake2b` | BLAKE2b (RFC 7693): `Blake2b` hashes data in one piece or several, with a key or without, to 1 to 64 bytes |

At the top of the crate, `Secret` holds bytes that are overwritten when dropped, and `equal`
compares two values in constant time.

The crate makes no random bytes: salts, seeds and nonces are the caller's to supply.

```rust
use black_crypt::aead::{self, Key, Nonce};
use black_crypt::argon2id::{self, Costs, Passphrase, Salt};

let passphrase = Passphrase::new(typed);
let key = Key::from(argon2id::derive(&passphrase, Salt::new(&salt)?, Costs::new(65536, 3, 4)?)?);

let tag = aead::seal(&key, &Nonce::new(nonce), b"header", &mut data)?;
aead::open(&key, &Nonce::new(nonce), b"header", &mut data, &tag)?;
```

## Secrets

Types that hold a secret (`Secret`, `Key`, `Passphrase`, `Blake2b`) can't be cloned, show no content
in their debug form, have no `==`, and overwrite themselves with zeros when dropped. The operations
also overwrite their tables, hash states, buffers, keystream and one-time keys before they return.

They don't overwrite the sixteen working words of Argon2id's permutation (it would cost speed at
every call), nor single numbers that the compiler puts on the stack while it computes, some of which
an unoptimised build leaves behind; and `Blake2b::finish` returns plain bytes that may leave a copy on
the stack, so use `finish_secret` for a digest that is a secret.

All of it is best effort: safe Rust has no write that the compiler must keep, values that move leave
copies behind, and registers, the stack, swap, hibernation and core dumps are out of reach.

No branch, table index or division depends on secret bytes, with one exception, by design: after its
first half pass, Argon2id reads memory at places that depend on the passphrase, and the branches and
remainders that work out those places depend on it too. That is what the source says; safe Rust can't
promise what the compiler makes of it.

## Speed

Argon2id, 32 bytes of output, against `openssl` 3.5.10 on one thread (its times include starting
the program). Measured 2026-12-25 on an AMD Ryzen 9 9900X under WSL2 (Linux 6.18), each time the
least of five runs:

| Memory | Passes | Lanes | black-crypt | openssl | ours / openssl |
|---|---|---|---|---|---|
| 64 MiB | 3 | 1 | 169 ms | 96 ms | 1.76 |
| 64 MiB | 3 | 4 | 172 ms | 108 ms | 1.59 |
| 256 MiB | 3 | 4 | 724 ms | 444 ms | 1.63 |
| 2 GiB | 1 | 4 | 2535 ms | 1942 ms | 1.31 |

An unoptimised Argon2id takes seconds. This crate's own development profile is optimised; a
workspace that uses it should build it so too:

```toml
[profile.dev.package.black-crypt]
opt-level = 3
```

## Tests

`cargo test` runs everywhere, and includes every ChaCha20-Poly1305 vector of RFC 8439, the Argon2id
vector of RFC 9106 with the blocks it lists after each pass, and the BLAKE2b example of RFC 7693
round by round.

Two sets are run by hand, and skip `openssl` where there is none that can do it (3.2 or later):

- `cargo test --lib openssl -- --ignored --nocapture` compares random inputs with `openssl`;
- `cargo test --release --test speed -- --ignored --nocapture` prints the table above.

## License

MIT. See [LICENSE](LICENSE).
