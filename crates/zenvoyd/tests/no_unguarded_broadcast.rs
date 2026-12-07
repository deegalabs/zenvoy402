//! Tripwire for "every spend path goes through the guard" at the broadcast end: the wallet
//! database holds signed transactions from the build step on, and nothing may hand a stored
//! transaction to the network without a new guard decision (ADR-0019, Consequences). The only
//! broadcast call sites are the three that sit behind a guard decision made in the same
//! function or closure chain; adding another fails here and needs that decision documented.

// Test-only helpers: panicking on setup failure is the desired behavior.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Number of lines of `crates/<krate>/src` code (comments excluded) that contain `needle`,
/// per file name.
fn sites(krate: &str, needle: &str) -> Vec<(String, usize)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(krate)
        .join("src");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    let mut found = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        // Unit tests live at the end of each file behind `#[cfg(test)]`.
        let code = text.split("#[cfg(test)]").next().unwrap();
        let n = code
            .lines()
            .filter(|l| !l.trim_start().starts_with("//") && l.contains(needle))
            .count();
        if n > 0 {
            found.push((file.file_name().unwrap().to_string_lossy().into_owned(), n));
        }
    }
    found.sort();
    found
}

#[test]
fn a_stored_transaction_is_handed_to_the_network_in_one_place_only() {
    assert_eq!(
        sites("zenvoy-wallet", ".send_transaction("),
        vec![("lib.rs".to_string(), 1)],
        "lightwalletd is written to only by wallet::broadcast"
    );
}

#[test]
fn broadcast_is_called_only_from_the_three_guarded_paths() {
    assert_eq!(
        sites("zenvoyd", "broadcast(client, tx)")
            .into_iter()
            .chain(sites("zenvoyd", "broadcast(&mut client, tx)"))
            .collect::<Vec<_>>(),
        vec![
            ("service.rs".to_string(), 1), // inside `broadcast_within`, the splits' bounded broadcast
            ("service.rs".to_string(), 1), // `pay_once`, behind a guard reservation
        ]
    );
    // `broadcast_within` is called by the two split paths only, each behind
    // authorize_build_and_send_split.
    assert_eq!(
        sites("zenvoyd", "broadcast_within(client, tx,"),
        vec![
            ("main.rs".to_string(), 1),    // operator `split`
            ("service.rs".to_string(), 1), // the daemon's note-split round
        ]
    );
    // Any other call shape (a renamed binding, a rebroadcast of a stored transaction) must be
    // added to the lists above on purpose.
    let all: usize = sites("zenvoyd", "broadcast(").iter().map(|(_, n)| n).sum();
    assert_eq!(all, 2, "unexpected extra broadcast call site");
    let bounded: usize = sites("zenvoyd", "broadcast_within(")
        .iter()
        .map(|(_, n)| n)
        .sum();
    assert_eq!(
        bounded, 3,
        "unexpected extra broadcast_within call site (definition + 2)"
    );
}
