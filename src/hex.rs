//! For the tests: bytes and numbers from hexadecimal, as the standards print them.

/// The bytes; spaces, line ends and colons between the digits are skipped.
pub(crate) fn bytes(text: &str) -> Vec<u8> {
	let digits: Vec<u32> = text.chars().filter(|c| !c.is_whitespace() && *c != ':').map(|c| c.to_digit(16).expect("a hexadecimal digit")).collect();
	assert!(digits.len().is_multiple_of(2), "half a byte in {text}");
	digits.chunks(2).map(|pair| (pair[0] * 16 + pair[1]) as u8).collect()
}

pub(crate) fn array<const N: usize>(text: &str) -> [u8; N] {
	bytes(text).try_into().expect("the length the test asks for")
}

/// A text that RFC 8439 encrypts in Appendix A.2 and authenticates in A.3.
pub(crate) const IETF_NOTICE: &[u8] = b"Any submission to the IETF intended by the Contributor for publication as all or part of an IETF \
Internet-Draft or RFC and any statement made within the context of an IETF activity is considered an \"IETF Contribution\". Such \
statements include oral statements in IETF sessions, as well as written and electronic communications made at any time or place, \
which are addressed to";

/// Another.
pub(crate) const JABBERWOCKY: &[u8] =
	b"'Twas brillig, and the slithy toves\nDid gyre and gimble in the wabe:\nAll mimsy were the borogoves,\nAnd the mome raths outgrabe.";
