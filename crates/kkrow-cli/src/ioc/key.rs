use crate::show::StructuredCliError;
use anyhow::Result;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use keyring::Entry;
use kkrow_storage::ioc::{validate_api_key, SearchStopReason};
use std::io::{self, IsTerminal, Read, Write};
use zeroize::Zeroizing;

const SERVICE: &str = "kkrow";
const LEGACY_SERVICE: &str = "rrudrok";
const ACCOUNT: &str = "virustotal-api-key";

pub(super) fn register() -> Result<()> {
    if !interactive_terminal() {
        return Err(key_error(
            "ioc_key_terminal_required",
            "Run `kkrow ioc --key` in an interactive terminal to enter the key.",
        ));
    }

    let entry = Entry::new(SERVICE, ACCOUNT).map_err(|_| storage_error())?;
    save_key(&entry, prompt_key("VirusTotal API key: "))
}

pub(super) fn load() -> Result<Zeroizing<String>, SearchStopReason> {
    let interactive = interactive_terminal();
    search_key(
        read_current_or_legacy(|service| stored_password(service, interactive)),
        cfg!(target_os = "linux") && interactive,
        || entered_key(prompt_key("VirusTotal API key (this search only): ")),
    )
}

fn read_current_or_legacy(
    read: impl Fn(&str) -> keyring::Result<String>,
) -> keyring::Result<String> {
    match read(SERVICE) {
        Err(keyring::Error::NoEntry) => read(LEGACY_SERVICE),
        result => result,
    }
}

#[cfg(target_os = "linux")]
fn stored_password(service: &str, _interactive: bool) -> keyring::Result<String> {
    use keyring::secret_service::decode_error;
    use secret_service::{
        blocking::{Item, SecretService},
        EncryptionType,
    };
    use std::collections::HashMap;

    // Read the same attributes set by keyring, without requesting a desktop
    // unlock prompt that can block a noninteractive command.
    let session = SecretService::connect(EncryptionType::Dh).map_err(decode_error)?;
    let identity = [("service", service), ("username", ACCOUNT)];
    let mut attributes = HashMap::from(identity);
    attributes.insert("target", "default");
    let matches = session.search_items(attributes).map_err(decode_error)?;
    let read_secret = |item: Item<'_>| {
        item.ensure_unlocked().map_err(decode_error)?;
        let password = item.get_secret().map_err(decode_error)?;
        String::from_utf8(password).map_err(|err| keyring::Error::BadEncoding(err.into_bytes()))
    };
    if let Some(item) = unique_unlocked(matches.unlocked, matches.locked.len())? {
        return read_secret(item);
    }

    // keyring also recognizes legacy items without a target in the default collection.
    let collection = session.get_default_collection().map_err(decode_error)?;
    let legacy = collection
        .search_items(HashMap::from(identity))
        .map_err(decode_error)?;
    let item = unique_unlocked(legacy, 0)?.ok_or(keyring::Error::NoEntry)?;
    read_secret(item)
}

#[cfg(any(target_os = "linux", test))]
fn unique_unlocked<T>(mut unlocked: Vec<T>, locked: usize) -> keyring::Result<Option<T>> {
    match (unlocked.len(), locked) {
        (0 | 1, 0) => Ok(unlocked.pop()),
        (0, 1) => Err(keyring::Error::NoStorageAccess(
            io::Error::other("The Secret Service item is locked").into(),
        )),
        _ => Err(keyring::Error::Invalid(
            "credential".into(),
            "More than one Secret Service item matches".into(),
        )),
    }
}

#[cfg(target_os = "macos")]
fn stored_password(service: &str, interactive: bool) -> keyring::Result<String> {
    use security_framework::os::macos::keychain::SecKeychain;
    let map_error = |error| keyring::Error::NoStorageAccess(Box::new(error));
    let _quiet_read =
        if !interactive && SecKeychain::user_interaction_allowed().map_err(map_error)? {
            Some(SecKeychain::disable_user_interaction().map_err(map_error)?)
        } else {
            None
        };
    Entry::new(service, ACCOUNT)?.get_password()
}

#[cfg(target_os = "windows")]
fn stored_password(service: &str, _interactive: bool) -> keyring::Result<String> {
    Entry::new(service, ACCOUNT)?.get_password()
}

fn interactive_terminal() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

fn search_key(
    stored: keyring::Result<String>,
    allow_once: bool,
    prompt_once: impl FnOnce() -> Result<Zeroizing<String>, SearchStopReason>,
) -> Result<Zeroizing<String>, SearchStopReason> {
    match stored {
        Ok(key) => Ok(Zeroizing::new(key)),
        Err(keyring::Error::NoEntry) => Err(SearchStopReason::KeyMissing),
        Err(keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_))
            if allow_once =>
        {
            prompt_once()
        }
        Err(_) => Err(SearchStopReason::KeyUnavailable),
    }
}

fn prompt_key(prompt: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut terminal = io::stderr().lock();
    enable_raw_mode()?;
    let input = (|| {
        write!(terminal, "{prompt}")?;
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
            _ => key.push(byte[0]),
        }
    }
}

fn save_key(entry: &Entry, input: io::Result<Zeroizing<Vec<u8>>>) -> Result<()> {
    let key = entered_key(input).map_err(|reason| {
        let code = match reason {
            SearchStopReason::KeyCancelled => "ioc_key_cancelled",
            SearchStopReason::InvalidKey => "ioc_key_invalid",
            _ => "ioc_key_input_failed",
        };
        key_error(code, &reason.message())
    })?;
    entry.set_password(&key).map_err(|_| storage_error())
}

fn entered_key(
    input: io::Result<Zeroizing<Vec<u8>>>,
) -> Result<Zeroizing<String>, SearchStopReason> {
    let key = input.map_err(|error| match error.kind() {
        io::ErrorKind::Interrupted | io::ErrorKind::UnexpectedEof => SearchStopReason::KeyCancelled,
        _ => SearchStopReason::KeyInputFailed,
    })?;
    let key = std::str::from_utf8(&key).map_err(|_| SearchStopReason::InvalidKey)?;
    validate_api_key(key)?;
    Ok(Zeroizing::new(key.to_owned()))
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
    fn reads_legacy_service_only_if_the_new_key_is_missing() {
        let current = read_current_or_legacy(|service| {
            assert_eq!(service, "kkrow");
            Ok("current".into())
        });
        assert_eq!(current.unwrap(), "current");

        let legacy = read_current_or_legacy(|service| match service {
            "kkrow" => Err(keyring::Error::NoEntry),
            "rrudrok" => Ok("legacy".into()),
            _ => unreachable!(),
        });
        assert_eq!(legacy.unwrap(), "legacy");

        let denied = read_current_or_legacy(|service| {
            assert_eq!(service, "kkrow");
            Err(keyring::Error::NoStorageAccess(
                io::Error::other("locked").into(),
            ))
        });
        assert!(matches!(denied, Err(keyring::Error::NoStorageAccess(_))));
    }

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
        save_key(&entry, read_key(&b"fake-secondX\x7f-key\n"[..])).unwrap();
        assert_eq!(entry.get_password().unwrap(), "fake-second-key");
    }

    #[test]
    fn ioc_key_invalid_input_is_redacted_and_preserves_the_stored_key() {
        let entry = Entry::new_with_credential(Box::new(MockCredential::default()));
        entry.set_password("existing").unwrap();
        for input in [
            &b""[..],
            b"fixture secret",
            b"fixture\tsecret",
            b" fixture",
            b"fixture ",
            b"fixture\x01",
            b"fixture\xff",
            "fixture한".as_bytes(),
        ] {
            let line = [input, b"\n"].concat();
            let err = save_key(&entry, read_key(&line[..])).unwrap_err();
            assert_eq!(
                err.downcast_ref::<StructuredCliError>().unwrap().code,
                "ioc_key_invalid"
            );
            assert!(!format!("{err:#}").contains("fixture"));
            assert_eq!(entry.get_password().unwrap(), "existing");
        }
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

    #[test]
    fn ioc_key_search_distinguishes_missing_credentials_and_one_time_input() {
        let access_error =
            || keyring::Error::NoStorageAccess(io::Error::other("fixture private details").into());
        assert_eq!(
            search_key(Ok("fixture-stored".into()), true, || panic!(
                "stored key exists"
            ))
            .unwrap()
            .as_str(),
            "fixture-stored"
        );
        assert_eq!(
            search_key(Err(keyring::Error::NoEntry), true, || panic!("key missing")).unwrap_err(),
            SearchStopReason::KeyMissing
        );
        assert_eq!(
            search_key(Err(access_error()), false, || panic!(
                "no interactive terminal"
            ))
            .unwrap_err(),
            SearchStopReason::KeyUnavailable
        );
        assert_eq!(
            search_key(Err(access_error()), true, || Ok(Zeroizing::new(
                "fixture-one-time".into()
            )))
            .unwrap()
            .as_str(),
            "fixture-one-time"
        );
    }

    #[test]
    fn ioc_key_secret_service_only_selects_a_unique_unlocked_match() {
        assert_eq!(unique_unlocked(vec![1], 0).unwrap(), Some(1));
        assert_eq!(unique_unlocked::<u8>(vec![], 0).unwrap(), None);
        assert!(matches!(
            unique_unlocked::<u8>(vec![], 1),
            Err(keyring::Error::NoStorageAccess(_))
        ));
        assert!(matches!(
            unique_unlocked(vec![1], 1),
            Err(keyring::Error::Invalid(..))
        ));
        assert!(matches!(
            unique_unlocked(vec![1, 2], 0),
            Err(keyring::Error::Invalid(..))
        ));
    }
}
