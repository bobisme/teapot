//! SOCKS5 greeting and request framing on arbitrary bytes (bn-rii2).
//!
//! Checks: parsing never panics; a completed frame stays complete when
//! reparsed at its reported boundary; consumption and requested lengths stay
//! inside the protocol's fixed bounds.

#![no_main]

use teapot_core::socks5::{
    MAX_GREETING_LEN, MAX_REQUEST_LEN, Parse, parse_greeting, parse_request,
};

fn check<T: std::fmt::Debug + PartialEq>(
    input: &[u8],
    parsed: Parse<T>,
    max: usize,
    parse: impl Fn(&[u8]) -> Parse<T>,
) {
    match parsed {
        Parse::NeedMore { minimum } => {
            assert!(minimum > input.len());
            assert!(minimum <= max);
        }
        Parse::Complete { value, consumed } => {
            assert!(consumed <= input.len());
            assert!(consumed <= max);
            assert_eq!(
                parse(&input[..consumed]),
                Parse::Complete { value, consumed }
            );
        }
        Parse::Error(_) => {}
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    check(data, parse_greeting(data), MAX_GREETING_LEN, parse_greeting);
    check(data, parse_request(data), MAX_REQUEST_LEN, parse_request);
});
