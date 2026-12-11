//! `regx env`: per-user environment variables and PATH, without elevation.
//!
//! User variables live in `HKCU\Environment`, which a standard user owns, so
//! this is one of the few "system configuration" tasks a non-admin can do
//! completely. The built-in tools each get part of it wrong:
//!
//! * `setx` silently truncates values at 1,024 characters — the classic way a
//!   long PATH gets destroyed — and expands `%VAR%` references into REG_SZ,
//!   losing the REG_EXPAND_SZ type that keeps them late-bound.
//! * `reg add` writes the value but never broadcasts `WM_SETTINGCHANGE`, so
//!   Explorer and every shell started from it keep the stale environment
//!   until the next sign-in.
//!
//! regx edits the variable through the same policy/undo/audit pipeline as
//! `set`, keeps (or chooses) the right string type, edits PATH as a list
//! instead of a string, and broadcasts the change. Machine variables
//! (`HKLM\SYSTEM\...\Session Manager\Environment`) are read-only here: writing
//! them needs administrator rights, which regx never requests.

use crate::model::{fold_str, REG_EXPAND_SZ, REG_SZ};

/// Registry key holding the current user's variables.
pub const USER_KEY: &str = r"HKEY_CURRENT_USER\Environment";
/// Registry key holding machine-wide variables (read-only for regx).
pub const MACHINE_KEY: &str =
    r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// Windows limits one environment variable to 32,767 characters including the
/// terminating NUL; refusing longer values is better than writing a variable
/// that `CreateProcess` will reject or truncate.
pub const MAX_VALUE_CHARS: usize = 32_766;

/// Check a variable name before it reaches the registry.
pub fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("environment variable name must not be empty".into());
    }
    if name.contains('=') {
        return Err(format!(
            "environment variable name {name:?} must not contain '='"
        ));
    }
    if name.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(format!(
            "environment variable name {name:?} must not contain control characters"
        ));
    }
    if name.encode_utf16().count() > MAX_VALUE_CHARS {
        return Err("environment variable name is too long".into());
    }
    Ok(())
}

/// Check a value's length and content before it reaches the registry.
pub fn validate_value(value: &str) -> Result<(), String> {
    if value.contains('\0') {
        return Err("environment variable value must not contain NUL".into());
    }
    let chars = value.encode_utf16().count();
    if chars > MAX_VALUE_CHARS {
        return Err(format!(
            "value is {chars} UTF-16 units; Windows allows at most {MAX_VALUE_CHARS}"
        ));
    }
    Ok(())
}

/// Whether `value` contains a `%NAME%` reference that only REG_EXPAND_SZ keeps
/// late-bound.
pub fn has_reference(value: &str) -> bool {
    let mut rest = value;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(0) => rest = &after[1..],
            Some(end) => {
                let name = &after[..end];
                if !name.is_empty() && !name.contains(char::is_whitespace) {
                    return true;
                }
                rest = &after[end..];
            }
            None => return false,
        }
    }
    false
}

/// Whether a variable name suggests a credential (`GITHUB_TOKEN`,
/// `OPENAI_API_KEY`, `DB_PASSWORD`). `env list` masks these unless `--reveal`
/// is given, so a routine listing pasted into a ticket does not leak them.
pub fn looks_secret(name: &str) -> bool {
    const WORDS: [&str; 10] = [
        "KEY",
        "APIKEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PWD",
        "CREDENTIAL",
        "CREDENTIALS",
        "PAT",
    ];
    let upper = name.to_uppercase();
    upper
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| WORDS.contains(&word))
        || ["TOKEN", "SECRET", "PASSWORD", "APIKEY"]
            .iter()
            .any(|suffix| upper.ends_with(suffix))
}

/// How `env set` chooses the stored string type.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TypeChoice {
    /// Keep an existing variable's type; for a new one, REG_EXPAND_SZ only when
    /// the value contains a `%NAME%` reference.
    Auto,
    Sz,
    Expand,
}

/// Resolve the type to write for `value`, given the variable's current type.
pub fn choose_type(choice: TypeChoice, existing: Option<u32>, value: &str) -> u32 {
    match choice {
        TypeChoice::Sz => REG_SZ,
        TypeChoice::Expand => REG_EXPAND_SZ,
        TypeChoice::Auto => {
            if has_reference(value) {
                REG_EXPAND_SZ
            } else {
                match existing {
                    Some(REG_EXPAND_SZ) => REG_EXPAND_SZ,
                    _ => REG_SZ,
                }
            }
        }
    }
}

/// Split a PATH-style value into its non-empty entries, preserving their text.
pub fn split_list(value: &str) -> Vec<String> {
    value
        .split(';')
        .filter(|entry| !entry.trim().is_empty())
        .map(str::to_string)
        .collect()
}

pub fn join_list(entries: &[String]) -> String {
    entries.join(";")
}

/// Comparison key for a PATH entry: surrounding whitespace and quotes,
/// separator style, trailing separators and case do not make two directories
/// different. A drive root keeps its separator (`C:\` and `C:` differ).
pub fn entry_key(entry: &str) -> String {
    let trimmed = entry.trim().trim_matches('"').trim();
    let mut text = trimmed.replace('/', "\\");
    while text.ends_with('\\') && text.len() > 1 && !text.ends_with(":\\") {
        text.pop();
    }
    fold_str(&text)
}

/// Index of the first entry equal to `entry` under [`entry_key`].
pub fn position(entries: &[String], entry: &str) -> Option<usize> {
    let key = entry_key(entry);
    entries.iter().position(|item| entry_key(item) == key)
}

/// For each entry, the index of an earlier entry it duplicates.
pub fn duplicate_of(entries: &[String]) -> Vec<Option<usize>> {
    let keys: Vec<String> = entries.iter().map(|entry| entry_key(entry)).collect();
    keys.iter()
        .enumerate()
        .map(|(index, key)| keys[..index].iter().position(|earlier| earlier == key))
        .collect()
}

/// Validate one directory supplied for `env path add/remove`.
pub fn validate_entry(entry: &str) -> Result<(), String> {
    if entry.trim().is_empty() {
        return Err("PATH entry must not be empty".into());
    }
    if entry.contains(';') {
        return Err(format!(
            "PATH entry {entry:?} contains ';'; add one directory per argument"
        ));
    }
    validate_value(entry)
}

/// Outcome of a list edit.
#[derive(Debug, PartialEq, Eq)]
pub struct ListEdit {
    pub entries: Vec<String>,
    /// Entries that were added, removed, or dropped as duplicates.
    pub changed: Vec<String>,
}

/// Add `dirs` (in order) unless already present. With `prepend`, the new
/// entries go first, keeping their relative order.
pub fn list_add(entries: &[String], dirs: &[String], prepend: bool) -> ListEdit {
    let mut added: Vec<String> = Vec::new();
    for dir in dirs {
        let dir = dir.trim().to_string();
        if position(entries, &dir).is_none() && position(&added, &dir).is_none() {
            added.push(dir);
        }
    }
    let result = if prepend {
        added
            .iter()
            .cloned()
            .chain(entries.iter().cloned())
            .collect()
    } else {
        entries
            .iter()
            .cloned()
            .chain(added.iter().cloned())
            .collect()
    };
    ListEdit {
        entries: result,
        changed: added,
    }
}

/// Remove every entry equal to one of `dirs` under [`entry_key`].
pub fn list_remove(entries: &[String], dirs: &[String]) -> ListEdit {
    let keys: Vec<String> = dirs.iter().map(|dir| entry_key(dir)).collect();
    let (removed, kept): (Vec<String>, Vec<String>) = entries
        .iter()
        .cloned()
        .partition(|entry| keys.contains(&entry_key(entry)));
    ListEdit {
        entries: kept,
        changed: removed,
    }
}

/// Drop later duplicates, keeping the first (highest-precedence) occurrence.
pub fn list_dedupe(entries: &[String]) -> ListEdit {
    let marks = duplicate_of(entries);
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for (entry, mark) in entries.iter().zip(marks) {
        if mark.is_some() {
            dropped.push(entry.clone());
        } else {
            kept.push(entry.clone());
        }
    }
    ListEdit {
        entries: kept,
        changed: dropped,
    }
}

#[cfg(windows)]
mod sys {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn ExpandEnvironmentStringsW(src: *const u16, dst: *mut u16, size: u32) -> u32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        pub fn SendMessageTimeoutW(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: isize,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> isize;
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Expand `%NAME%` references against this process's environment.
#[cfg(windows)]
pub fn expand(text: &str) -> String {
    let source = wide(text);
    let mut size = 512u32;
    loop {
        let mut buffer = vec![0u16; size as usize];
        // SAFETY: `source` is NUL-terminated and `buffer` holds `size` units.
        let needed =
            unsafe { sys::ExpandEnvironmentStringsW(source.as_ptr(), buffer.as_mut_ptr(), size) };
        if needed == 0 {
            return text.to_string();
        }
        if needed <= size {
            let end = buffer.iter().position(|&unit| unit == 0).unwrap_or(0);
            return String::from_utf16_lossy(&buffer[..end]);
        }
        size = needed;
    }
}

#[cfg(not(windows))]
pub fn expand(text: &str) -> String {
    text.to_string()
}

/// Tell running applications (Explorer above all) that the environment
/// changed. Returns false when the broadcast timed out or failed; the registry
/// write itself is already durable either way.
#[cfg(windows)]
pub fn broadcast_change() -> bool {
    const HWND_BROADCAST: isize = 0xffff;
    const WM_SETTINGCHANGE: u32 = 0x001a;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;
    let area = wide("Environment");
    let mut result = 0usize;
    // SAFETY: `area` outlives the synchronous call; the result pointer is valid.
    let sent = unsafe {
        sys::SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            area.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            5_000,
            &mut result,
        )
    };
    sent != 0
}

#[cfg(not(windows))]
pub fn broadcast_change() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn names_reject_equals_empty_and_controls() {
        assert!(validate_name("JAVA_HOME").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("A=B").is_err());
        assert!(validate_name("A\nB").is_err());
    }

    #[test]
    fn values_reject_nul_and_overlong_but_accept_long_paths_setx_would_truncate() {
        assert!(validate_value(&"x".repeat(5_000)).is_ok());
        assert!(validate_value(&"x".repeat(MAX_VALUE_CHARS)).is_ok());
        assert!(validate_value(&"x".repeat(MAX_VALUE_CHARS + 1)).is_err());
        assert!(validate_value("a\0b").is_err());
    }

    #[test]
    fn references_need_a_non_empty_name_without_spaces() {
        assert!(has_reference(r"%USERPROFILE%\bin"));
        assert!(has_reference("a%%b%X%"));
        assert!(!has_reference("100% sure"));
        assert!(!has_reference("50% to 60% done"));
        assert!(!has_reference("%%"));
        assert!(!has_reference("plain"));
    }

    #[test]
    fn auto_type_preserves_expand_and_promotes_references() {
        assert_eq!(choose_type(TypeChoice::Auto, None, "C:\\x"), REG_SZ);
        assert_eq!(choose_type(TypeChoice::Auto, None, "%TEMP%"), REG_EXPAND_SZ);
        assert_eq!(
            choose_type(TypeChoice::Auto, Some(REG_EXPAND_SZ), "C:\\x"),
            REG_EXPAND_SZ
        );
        assert_eq!(choose_type(TypeChoice::Auto, Some(REG_SZ), "C:\\x"), REG_SZ);
        assert_eq!(choose_type(TypeChoice::Sz, None, "%TEMP%"), REG_SZ);
        assert_eq!(choose_type(TypeChoice::Expand, None, "x"), REG_EXPAND_SZ);
    }

    #[test]
    fn entry_keys_ignore_case_quotes_slashes_and_trailing_separators() {
        assert_eq!(entry_key(r"C:\Tools\"), entry_key("c:/tools"));
        assert_eq!(
            entry_key("\"C:\\Program Files\\Git\\cmd\""),
            entry_key(r"c:\program files\git\CMD")
        );
        assert_ne!(entry_key(r"C:\"), entry_key("C:"));
        assert_eq!(entry_key(r"C:\\"), entry_key(r"C:\"));
    }

    #[test]
    fn split_drops_empty_entries_and_join_round_trips() {
        let entries = split_list(r"C:\a;;C:\b; ;");
        assert_eq!(entries, list(&[r"C:\a", r"C:\b"]));
        assert_eq!(join_list(&entries), r"C:\a;C:\b");
    }

    #[test]
    fn add_is_idempotent_and_honours_prepend_order() {
        let base = list(&[r"C:\a", r"C:\b"]);
        let edit = list_add(&base, &list(&[r"c:\A\", r"C:\c", r"C:\d", r"C:\c"]), false);
        assert_eq!(edit.entries, list(&[r"C:\a", r"C:\b", r"C:\c", r"C:\d"]));
        assert_eq!(edit.changed, list(&[r"C:\c", r"C:\d"]));
        let edit = list_add(&base, &list(&[r"C:\c", r"C:\d"]), true);
        assert_eq!(edit.entries, list(&[r"C:\c", r"C:\d", r"C:\a", r"C:\b"]));
        assert!(list_add(&base, &list(&[r"C:\B"]), false).changed.is_empty());
    }

    #[test]
    fn remove_drops_every_equivalent_occurrence() {
        let base = list(&[r"C:\a", r"C:\b\", r"c:/B", r"C:\c"]);
        let edit = list_remove(&base, &list(&[r"C:\b"]));
        assert_eq!(edit.entries, list(&[r"C:\a", r"C:\c"]));
        assert_eq!(edit.changed.len(), 2);
    }

    #[test]
    fn dedupe_keeps_the_first_occurrence() {
        let base = list(&[r"C:\a", r"C:\b", r"c:\A\", r"C:\c", r"C:\B"]);
        assert_eq!(
            duplicate_of(&base),
            vec![None, None, Some(0), None, Some(1)]
        );
        let edit = list_dedupe(&base);
        assert_eq!(edit.entries, list(&[r"C:\a", r"C:\b", r"C:\c"]));
        assert_eq!(edit.changed, list(&[r"c:\A\", r"C:\B"]));
    }

    #[test]
    fn credential_like_names_are_flagged() {
        for name in [
            "GEMINI_API_KEY",
            "GITHUB_TOKEN",
            "db-password",
            "AWS_SECRET_ACCESS_KEY",
            "NPMTOKEN",
        ] {
            assert!(looks_secret(name), "{name}");
        }
        for name in [
            "Path",
            "TEMP",
            "GOPATH",
            "KEYBOARD_LAYOUT",
            "OneDrive",
            "PATHEXT",
        ] {
            assert!(!looks_secret(name), "{name}");
        }
    }

    #[test]
    fn entries_with_separators_are_refused() {
        assert!(validate_entry(r"C:\a;C:\b").is_err());
        assert!(validate_entry("  ").is_err());
        assert!(validate_entry(r"C:\a").is_ok());
    }
}
