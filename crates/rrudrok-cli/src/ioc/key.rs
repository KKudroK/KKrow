use crate::show::StructuredCliError;
use anyhow::Result;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use keyring::Entry;
use std::io::{self, IsTerminal, Read, Write};
use zeroize::Zeroizing;

pub(super) fn register() -> Result<()> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(key_error(
            "ioc_key_terminal_required",
            "Run `rrudrok ioc --key` in an interactive terminal to enter the key.",
        ));
    }

    let entry = Entry::new("rrudrok", "virustotal-api-key").map_err(|_| storage_error())?;
    save_key(&entry, prompt_key())
}

fn prompt_key() -> io::Result<Zeroizing<Vec<u8>>> {
    let mut terminal = io::stderr().lock();
    enable_raw_mode()?;
    let input = (|| {
        write!(terminal, "VirusTotal API key: ")?;
        terminal.flush()?;
        read_key(io::stdin().lock())
    })();
    // Restore the terminal on both a submitted line and a cancelled or failed read.
    let restored = disable_raw_mode();
    let newline = writeln!(terminal);
    let key = input?;
    restored?;
    newline?;
    Ok(key)
}

fn read_key(mut input: impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut key = Zeroizing::new(Vec::new());
    let mut byte = Zeroizing::new([0]);
    loop {
        input.read_exact(&mut *byte)?;
        match byte[0] {
            b'\n' | b'\r' => return Ok(key),
            0x03 | 0x04 | 0x1b => return Err(io::ErrorKind::Interrupted.into()),
            0x08 | 0x7f => {
                key.pop();
            }
            b' '..=b'~' | b'\t' => key.push(byte[0]),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

fn save_key(entry: &Entry, input: io::Result<Zeroizing<Vec<u8>>>) -> Result<()> {
    let key = input.map_err(|error| match error.kind() {
        io::ErrorKind::Interrupted | io::ErrorKind::UnexpectedEof => key_error(
            "ioc_key_cancelled",
            "VirusTotal API key entry was cancelled.",
        ),
        _ => key_error(
            "ioc_key_input_failed",
            "Could not read the hidden terminal input.",
        ),
    })?;
    let key = std::str::from_utf8(&key)?.trim();
    if key.is_empty() {
        return Err(key_error(
            "ioc_key_empty",
            "The VirusTotal API key is empty.",
        ));
    }
    entry.set_password(key).map_err(|_| storage_error())
}

fn storage_error() -> anyhow::Error {
    key_error(
        "ioc_key_store_failed",
        if cfg!(target_os = "linux") {
            "Could not save the key. Check that this session has an unlocked Secret Service."
        } else {
            "Could not save the key. Check that your OS credential store is available and unlocked."
        },
    )
}

fn key_error(code: &'static str, message: &str) -> anyhow::Error {
    StructuredCliError {
        code,
        message: message.into(),
        hint: None,
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyring::mock::MockCredential;

    #[test]
    fn ioc_key_registration_replaces_existing_key_only_after_valid_input() {
        let entry = Entry::new_with_credential(Box::new(MockCredential::default()));
        assert!(matches!(entry.get_password(), Err(keyring::Error::NoEntry)));
        save_key(&entry, read_key(&b"fake-first-key\r"[..])).unwrap();
        for input in [
            &b" \t \n"[..],
            &b"partial\x03"[..],
            &b"partial\x04"[..],
            &b"partial\x1b"[..],
            &b"partial"[..],
        ] {
            assert!(save_key(&entry, read_key(input)).is_err());
            assert_eq!(entry.get_password().unwrap(), "fake-first-key");
        }
        save_key(&entry, read_key(&b" fake-secondX\x7f-key \n"[..])).unwrap();
        assert_eq!(entry.get_password().unwrap(), "fake-second-key");
    }

    #[test]
    fn ioc_key_store_error_does_not_print_backend_details() {
        let mock = MockCredential::default();
        let fake_key = "fake-key-in-backend-error";
        mock.set_error(keyring::Error::NoStorageAccess(
            io::Error::other(fake_key).into(),
        ));
        let entry = Entry::new_with_credential(Box::new(mock));
        let input = format!("{fake_key}\n");
        let err = save_key(&entry, read_key(input.as_bytes())).unwrap_err();
        assert_eq!(
            err.downcast_ref::<StructuredCliError>().unwrap().code,
            "ioc_key_store_failed"
        );
        assert!(!format!("{err:#}").contains(fake_key));
        assert!(matches!(entry.get_password(), Err(keyring::Error::NoEntry)));
    }
}
