#![allow(clippy::unwrap_used, reason = "tests")]

use proptest::prelude::*;

use super::*;

/// A reader over `data` that gives at most `chunk` bytes a call and records
/// the furthest any request could have reached and every request's size.
struct Counting {
    data: Vec<u8>,
    at: usize,
    chunk: usize,
    reach: u64,
    asked: Vec<usize>,
}

impl Counting {
    fn new(data: Vec<u8>, chunk: usize) -> Self {
        Self {
            data,
            at: 0,
            chunk,
            reach: 0,
            asked: Vec::new(),
        }
    }
}

impl Read for Counting {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.asked.push(out.len());
        self.reach = self.reach.max((self.at + out.len()) as u64);
        let n = out.len().min(self.chunk).min(self.data.len() - self.at);
        out[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// Everything the reader gives, as `(line, ended)` pieces joined into lines
/// (a last line the input cut has no end), and how it stopped.
fn lines_of(capped: &mut Capped, reader: &mut impl Read) -> (Vec<Vec<u8>>, Refill) {
    let mut done = Vec::new();
    let mut line = Vec::new();
    let last = loop {
        if capped.is_drained() {
            match capped.refill(reader).unwrap() {
                Refill::Data => {}
                other => break other,
            }
        }
        let (part, ended) = capped.next_piece();
        line.extend_from_slice(part);
        if ended {
            done.push(std::mem::take(&mut line));
        }
    };
    (done, last)
}

#[test]
fn a_request_never_asks_for_more_than_the_cap_leaves() {
    let mut reader = Counting::new(b"abc\ndef\n".to_vec(), usize::MAX);
    let mut capped = Capped::new(8, 5);
    assert_eq!(capped.refill(&mut reader), Ok(Refill::Data));
    assert_eq!(reader.asked, [5]);
    assert_eq!(capped.bytes_read(), 5);
    assert_eq!(capped.next_piece(), (&b"abc"[..], true));
    assert_eq!(capped.next_piece(), (&b"d"[..], false));
    // At the cap the reader is not asked again.
    assert_eq!(capped.refill(&mut reader), Ok(Refill::Cap));
    assert_eq!(reader.asked, [5]);
}

#[test]
fn the_cap_is_charged_with_what_a_read_returned() {
    // One byte a call: eight reads of one byte each fit a cap of eight.
    let mut reader = Counting::new(b"abcdefgh\nij".to_vec(), 1);
    let mut capped = Capped::new(64, 8);
    let (lines, last) = lines_of(&mut capped, &mut reader);
    assert!(lines.is_empty(), "the line is cut by the cap: {lines:?}");
    assert_eq!(last, Refill::Cap);
    assert_eq!(capped.bytes_read(), 8);
    assert!(reader.asked.iter().all(|&n| n <= 8), "{:?}", reader.asked);
    assert_eq!(reader.reach, 8);
}

#[test]
fn a_cap_of_zero_reads_nothing() {
    let mut reader = Counting::new(b"x\n".to_vec(), 1);
    let mut capped = Capped::new(8, 0);
    assert_eq!(capped.refill(&mut reader), Ok(Refill::Cap));
    assert_eq!(reader.asked, Vec::<usize>::new());
}

/// Fails once as interrupted, then for good.
struct Bad(bool);
impl Read for Bad {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        if std::mem::replace(&mut self.0, true) {
            Err(io::Error::other("SECRET-CONTENT-NEVER-SHOWN"))
        } else {
            Err(io::ErrorKind::Interrupted.into())
        }
    }
}

#[test]
fn the_end_is_told_from_the_cap_and_an_error_gives_its_kind() {
    let mut capped = Capped::new(8, 100);
    assert_eq!(
        capped.refill(&mut Counting::new(Vec::new(), 4)),
        Ok(Refill::End)
    );
    // An interrupted read is retried; the next error is the answer.
    assert_eq!(capped.refill(&mut Bad(false)), Err(io::ErrorKind::Other));
}

#[test]
fn a_reader_that_claims_more_than_it_was_given_is_charged_the_request() {
    struct Liar;
    impl Read for Liar {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            out.fill(b'x');
            Ok(out.len() + 100)
        }
    }
    let mut capped = Capped::new(16, 5);
    assert_eq!(capped.refill(&mut Liar), Ok(Refill::Data));
    assert_eq!(capped.bytes_read(), 5);
    assert_eq!(capped.next_piece(), (&b"xxxxx"[..], false));
}

#[test]
fn start_begins_a_new_input_and_wipe_clears_the_buffer() {
    let mut capped = Capped::new(8, 3);
    let mut reader = Counting::new(b"abc\n".to_vec(), 8);
    assert_eq!(capped.refill(&mut reader), Ok(Refill::Data));
    capped.wipe();
    assert!(capped.buffer().iter().all(|&b| b == 0));
    assert!(capped.is_drained());
    capped.start(4);
    assert_eq!(capped.bytes_read(), 0);
    assert_eq!(capped.refill(&mut reader), Ok(Refill::Data));
    assert_eq!(capped.bytes_read(), 1);
    assert_eq!(capped.next_piece(), (&b""[..], true));
    assert_eq!(capped.refill(&mut reader), Ok(Refill::End));
}

#[test]
fn the_cap_does_not_change_while_bytes_are_read() {
    let mut reader = Counting::new(b"abcdefgh".to_vec(), usize::MAX);
    let mut capped = Capped::new(8, 3);
    assert_eq!(capped.cap(), 3);
    assert_eq!(capped.refill(&mut reader), Ok(Refill::Data));
    assert_eq!(capped.cap(), 3);
    assert_eq!(reader.asked, [3]);
    // A new input starts with nothing buffered from the old one.
    capped.start(2);
    assert_eq!((capped.cap(), capped.bytes_read()), (2, 0));
    assert!(capped.is_drained());
    assert_eq!(capped.next_piece(), (&b""[..], false));
}

proptest! {
    /// Over any input, buffer, cap and read size (short reads included), no
    /// request goes past the cap, the bytes counted are the bytes given and
    /// the lines are those of the first `cap` bytes.
    #[test]
    fn no_request_goes_past_the_cap_and_the_lines_are_those_of_the_capped_input(
        data in proptest::collection::vec(prop_oneof![Just(b'\n'), any::<u8>()], 0..600),
        buffer in 1usize..40,
        cap in 0u64..700,
        chunk in 1usize..50,
    ) {
        let mut reader = Counting::new(data.clone(), chunk);
        let mut capped = Capped::new(buffer, cap);
        let (lines, last) = lines_of(&mut capped, &mut reader);
        prop_assert!(reader.reach <= cap, "a request reached {} of {}", reader.reach, cap);
        prop_assert!(reader.asked.iter().all(|&n| n <= buffer));
        prop_assert_eq!(capped.bytes_read(), reader.at as u64);
        let seen = &data[..data.len().min(usize::try_from(cap).unwrap())];
        let mut want: Vec<Vec<u8>> = seen.split(|b| *b == b'\n').map(<[u8]>::to_vec).collect();
        want.pop(); // what follows the last newline is not a whole line
        prop_assert_eq!(lines, want);
        // The end is only told when the input ended before the cap.
        let ended_first = (data.len() as u64) < cap;
        prop_assert_eq!(last == Refill::End, ended_first);
    }
}
