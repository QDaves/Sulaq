use std::collections::HashSet;

use super::names::split;
use crate::extract::Side;

const FILLER: [&str; 30] = [
    "on",
    "send",
    "message",
    "messages",
    "event",
    "events",
    "composer",
    "handle",
    "handler",
    "ctrl",
    "controller",
    "view",
    "manager",
    "widget",
    "component",
    "tab",
    "habbo",
    "init",
    "initialize",
    "click",
    "clicked",
    "button",
    "mouse",
    "msg",
    "the",
    "do",
    "callback",
    "listener",
    "parser",
    "data",
];
const MAXIMUM_WORDS: usize = 5;

pub struct Clues<'a> {
    pub side: Side,
    pub callbacks: Vec<String>,
    pub sites: &'a [(String, String, Vec<String>, Vec<String>)],
    pub package: Option<&'a str>,
    pub tokens: &'a str,
    pub arity: i32,
}

pub struct Derived {
    pub name: String,
    pub basis: &'static str,
}

fn meaningful(text: &str) -> Vec<String> {
    split(text)
        .into_iter()
        .filter(|word| !FILLER.contains(&word.as_str()) && !word.chars().all(|letter| letter.is_ascii_digit()))
        .collect()
}

fn compose(parts: &[Vec<String>]) -> String {
    let mut seen = HashSet::new();
    let mut out = String::new();
    let mut count = 0;
    for word in parts.iter().flatten() {
        if count == MAXIMUM_WORDS || !seen.insert(word.clone()) {
            continue;
        }
        let mut letters = word.chars();
        if let Some(first) = letters.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(letters);
            count += 1;
        }
    }
    out
}

pub fn derive(clues: &Clues<'_>) -> Derived {
    if let Some(callback) = clues.callbacks.iter().map(|text| meaningful(text)).find(|words| words.len() >= 2) {
        return Derived { name: compose(&[callback]), basis: "callback" };
    }
    let mut ranked: Vec<(Vec<String>, Vec<String>)> =
        clues.sites.iter().map(|(owner, method, _, _)| (meaningful(owner), meaningful(method))).collect();
    ranked.sort_by(|a, b| (b.1.is_empty(), b.0.is_empty()).cmp(&(a.1.is_empty(), a.0.is_empty())).reverse().then(a.cmp(b)));
    if let Some((owner, action)) = ranked.first().filter(|(_, action)| !action.is_empty()) {
        return Derived { name: compose(&[owner.clone(), action.clone()]), basis: "site" };
    }
    if let Some(words) =
        clues.sites.iter().flat_map(|site| site.2.iter()).map(|text| key_words(text)).find(|words| !words.is_empty())
    {
        return Derived { name: compose(std::slice::from_ref(&words)), basis: "text" };
    }
    let mut idents: Vec<String> = Vec::new();
    for word in clues.sites.iter().flat_map(|site| site.3.iter()).flat_map(|ident| meaningful(ident)) {
        if idents.len() < 2 && !idents.contains(&word) {
            idents.push(word);
        }
    }
    let shape = shape(clues);
    if let Some((owner, _)) = ranked.first().filter(|(owner, _)| !owner.is_empty()) {
        let detail = if idents.is_empty() { shape } else { idents };
        return Derived { name: compose(&[owner.clone(), detail]), basis: "owner" };
    }
    let lead: Vec<String> = clues.package.map(meaningful).unwrap_or_default();
    let name = compose(&[lead.clone(), shape]);
    Derived { name, basis: if lead.is_empty() { "structure" } else { "package" } }
}

fn shape(clues: &Clues<'_>) -> Vec<String> {
    match clues.side {
        Side::Out => match clues.arity {
            0 => vec!["request".to_owned()],
            1 => vec!["value".to_owned()],
            count => vec![format!("values{count}")],
        },
        Side::In => {
            if clues.tokens.is_empty() {
                return vec!["signal".to_owned()];
            }
            let mut words: Vec<String> = Vec::new();
            for letter in clues.tokens.chars() {
                let word = match letter {
                    'i' => "int",
                    's' => "string",
                    'b' | 'B' => "flag",
                    'l' | 'h' => "long",
                    '[' => "list",
                    '(' => "entry",
                    _ => continue,
                };
                if words.last().map(String::as_str) != Some(word) {
                    words.push(word.to_owned());
                }
            }
            words.truncate(3);
            words.push("update".to_owned());
            words
        }
    }
}

fn key_words(text: &str) -> Vec<String> {
    const GENERIC: [&str; 16] = [
        "title",
        "body",
        "desc",
        "description",
        "text",
        "name",
        "url",
        "enabled",
        "caption",
        "info",
        "label",
        "png",
        "ok",
        "header",
        "button",
        "link",
    ];
    text.split(|letter: char| !letter.is_ascii_alphanumeric())
        .flat_map(split)
        .filter(|word| {
            word.len() > 1
                && !GENERIC.contains(&word.as_str())
                && !FILLER.contains(&word.as_str())
                && !word.chars().all(|letter| letter.is_ascii_digit())
        })
        .take(4)
        .collect()
}

pub fn details(clues: &Clues<'_>) -> Vec<String> {
    let shape = shape(clues);
    let package: Vec<String> = clues.package.map(meaningful).unwrap_or_default();
    let mut found = vec![compose(std::slice::from_ref(&shape)), compose(std::slice::from_ref(&package)), compose(&[package, shape.clone()])];
    for (owner, method, texts, idents) in clues.sites {
        found.push(compose(&[meaningful(owner), meaningful(method)]));
        found.push(compose(&[meaningful(method), shape.clone()]));
        for text in texts {
            found.push(compose(&[key_words(text)]));
        }
        let names: Vec<String> = idents.iter().flat_map(|ident| meaningful(ident)).collect();
        found.push(compose(&[names]));
    }
    found.retain(|detail| !detail.is_empty());
    found.dedup();
    found
}

pub fn unique(base: &str, details: &[String], taken: &mut HashSet<String>) -> String {
    if taken.insert(base.to_ascii_lowercase()) {
        return base.to_owned();
    }
    for detail in details.iter().filter(|detail| !detail.is_empty()) {
        let candidate = format!("{base}{detail}");
        if taken.insert(candidate.to_ascii_lowercase()) {
            return candidate;
        }
    }
    let mut candidate = base.to_owned();
    let mut counter = 1;
    while !taken.insert(candidate.to_ascii_lowercase()) {
        counter += 1;
        candidate = format!("{base}{counter}");
    }
    candidate
}
