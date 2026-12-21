use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use rand::Rng;
use rand::distr::Alphanumeric;

use crate::protocol::ExtensionInfo;

const COOKIE_LEN: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Trusted,
    Unverified,
    Rejected,
}

#[derive(Default)]
pub struct CookieJar {
    single_use: Mutex<HashMap<String, Vec<String>>>,
    persistent: Mutex<HashSet<String>>,
}

impl CookieJar {
    pub fn issue(&self, filename: &str) -> String {
        let cookie = fresh_cookie();
        lock(&self.single_use).entry(filename.to_owned()).or_default().push(cookie.clone());
        cookie
    }

    pub fn issue_persistent(&self) -> String {
        let cookie = fresh_cookie();
        lock(&self.persistent).insert(cookie.clone());
        cookie
    }

    pub fn revoke(&self, filename: &str) {
        lock(&self.single_use).remove(filename);
    }

    pub fn revoke_one(&self, filename: &str, cookie: &str) {
        let mut single_use = lock(&self.single_use);
        if let Some(outstanding) = single_use.get_mut(filename) {
            outstanding.retain(|known| known != cookie);
            if outstanding.is_empty() {
                single_use.remove(filename);
            }
        }
    }

    pub fn revoke_persistent(&self, cookie: &str) {
        lock(&self.persistent).remove(cookie);
    }

    pub fn judge(&self, info: &ExtensionInfo) -> Verdict {
        if let Some(cookie) = &info.cookie
            && lock(&self.persistent).iter().any(|known| same_secret(known, cookie))
        {
            return Verdict::Trusted;
        }
        let Some(file) = &info.file else {
            return Verdict::Unverified;
        };
        let Some(given) = &info.cookie else {
            return Verdict::Rejected;
        };
        let mut single_use = lock(&self.single_use);
        let Some(outstanding) = single_use.get_mut(file) else {
            return Verdict::Rejected;
        };
        let Some(position) = outstanding.iter().position(|expected| same_secret(expected, given)) else {
            return Verdict::Rejected;
        };
        outstanding.swap_remove(position);
        if outstanding.is_empty() {
            single_use.remove(file);
        }
        Verdict::Trusted
    }
}

fn same_secret(expected: &str, given: &str) -> bool {
    let expected = expected.as_bytes();
    let given = given.as_bytes();
    let mut difference = expected.len() ^ given.len();
    for (index, byte) in expected.iter().enumerate() {
        difference |= usize::from(byte ^ given.get(index).copied().unwrap_or(0));
    }
    difference == 0
}

fn fresh_cookie() -> String {
    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(COOKIE_LEN)
        .map(char::from)
        .collect()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
