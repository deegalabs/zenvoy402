//! Reads one passphrase line from a non-terminal stdin without std's buffered `Stdin`.
//!
//! `std::io::stdin()` keeps a process-global 8 KiB buffer that the program cannot reach or
//! zeroize, so a passphrase read through it stays in the heap for the life of the process. That
//! is the daemon under systemd (the passphrase arrives on stdin, ADR-0014) and `unlock-service`
//! with a piped passphrase while it waits for the unit (ADR-0027). Here the descriptor is
//! duplicated and read one byte at a time into a buffer of fixed capacity: nothing past the
//! newline is consumed, and the buffer never reallocates, so no stale copy is left behind.

use std::io::{self, Read};

use zeroize::Zeroize;

/// Longest passphrase line accepted on a non-terminal stdin, in bytes.
pub const MAX_LINE: usize = 1024;

/// Reads one line (without `\n` or `\r\n`) from the process's stdin descriptor.
pub fn read_line() -> io::Result<String> {
    let mut file = stdin_file()?;
    read_line_from(&mut file, MAX_LINE)
}

#[cfg(unix)]
fn stdin_file() -> io::Result<std::fs::File> {
    use std::os::fd::AsFd;
    Ok(std::fs::File::from(
        io::stdin().as_fd().try_clone_to_owned()?,
    ))
}

#[cfg(windows)]
fn stdin_file() -> io::Result<std::fs::File> {
    use std::os::windows::io::AsHandle;
    Ok(std::fs::File::from(
        io::stdin().as_handle().try_clone_to_owned()?,
    ))
}

/// Reads up to the first `\n` (or end of input) from `r`, one byte per read so nothing after the
/// line is consumed. Lines longer than `max` bytes are refused. Every buffer is zeroized on the
/// error paths; on success the bytes move into the returned `String` without a copy.
pub fn read_line_from(r: &mut dyn Read, max: usize) -> io::Result<String> {
    let mut buf: Vec<u8> = Vec::with_capacity(max);
    let mut byte = [0u8; 1];
    let result = loop {
        match r.read(&mut byte) {
            Ok(0) => break Ok(()),
            Ok(_) if byte[0] == b'\n' => break Ok(()),
            Ok(_) if buf.len() == max => {
                break Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("passphrase line longer than {max} bytes"),
                ))
            }
            Ok(_) => buf.push(byte[0]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };
    byte.zeroize();
    if let Err(e) = result {
        buf.zeroize();
        return Err(e);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|e| {
        e.into_bytes().zeroize();
        io::Error::new(io::ErrorKind::InvalidData, "passphrase is not valid UTF-8")
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::io::Cursor;

    #[test]
    fn stops_at_the_newline_and_leaves_the_rest_unread() {
        let mut c = Cursor::new(b"first line\r\nsecond\n".to_vec());
        assert_eq!(read_line_from(&mut c, 64).unwrap(), "first line");
        assert_eq!(c.position(), 12, "nothing past the newline may be consumed");
        assert_eq!(read_line_from(&mut c, 64).unwrap(), "second");
        assert_eq!(read_line_from(&mut c, 64).unwrap(), "");
    }

    #[test]
    fn end_of_input_ends_the_line() {
        let mut c = Cursor::new(b"no newline".to_vec());
        assert_eq!(read_line_from(&mut c, 64).unwrap(), "no newline");
    }

    #[test]
    fn an_overlong_line_is_refused() {
        let mut c = Cursor::new(vec![b'a'; 10]);
        assert!(read_line_from(&mut c, 9).is_err());
        let mut c = Cursor::new(vec![b'a'; 9]);
        assert_eq!(read_line_from(&mut c, 9).unwrap().len(), 9);
    }

    #[test]
    fn invalid_utf8_is_refused() {
        let mut c = Cursor::new(vec![0xff, 0xfe, b'\n']);
        assert!(read_line_from(&mut c, 64).is_err());
    }
}
