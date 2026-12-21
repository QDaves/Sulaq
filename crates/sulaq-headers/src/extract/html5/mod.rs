mod asar;
mod context;
mod flow;
mod graph;
mod program;
mod registry;
mod tree;
mod walker;

use std::collections::HashMap;

use oxc_allocator::Allocator;
use oxc_parser::{ParseOptions, Parser};
use oxc_span::SourceType;

pub use asar::{Archive, Entry as ArchiveEntry, Manifest, is_archive, read_manifest};

use super::{ExtractError, Message, Platform, Profile, Side, sha256_hex};
use program::{Callable, Program};
use walker::Walker;

pub const BUNDLE_PATHS: [&str; 2] = ["habbo-air/HabboAirLauncher.app.js", "client/habbo-air/HabboAirLauncher.app.js"];
const MANIFEST_PATHS: [&str; 2] = ["release-manifest.json", "client/release-manifest.json"];
const MANIFEST_BUNDLE_PATH: &str = "habbo-air/HabboAirLauncher.app.js";
const MAXIMUM_BUNDLE_BYTES: u64 = 256 * 1024 * 1024;
const MAXIMUM_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const ANALYSIS_STACK: usize = 256 * 1024 * 1024;

pub fn extract(bytes: &[u8]) -> Result<Profile, ExtractError> {
    if is_archive(bytes) {
        extract_asar(bytes)
    } else {
        let text = std::str::from_utf8(bytes).map_err(|_| ExtractError::Script("the bundle is not valid UTF-8".into()))?;
        extract_script(text)
    }
}

pub fn extract_asar(bytes: &[u8]) -> Result<Profile, ExtractError> {
    let archive = Archive::read(bytes)?;
    let (bundle_path, manifest_path) = BUNDLE_PATHS
        .iter()
        .zip(MANIFEST_PATHS)
        .find(|(bundle, _)| archive.entry(bundle).is_some())
        .ok_or_else(|| ExtractError::Asar(format!("the asar archive contains neither {}", BUNDLE_PATHS.join(" nor "))))?;
    let entry = archive.entry(bundle_path).ok_or_else(|| ExtractError::Asar("bundle entry vanished".into()))?;
    if entry.unpacked {
        return Err(ExtractError::Asar("the bundle is stored outside the archive".into()));
    }
    if entry.integrity.is_none() {
        return Err(ExtractError::Asar("the bundle has no integrity data".into()));
    }
    if entry.size == 0 || entry.size > MAXIMUM_BUNDLE_BYTES {
        return Err(ExtractError::Asar("the bundle size is out of range".into()));
    }
    let bundle = archive.read_file(bundle_path)?;
    let manifest = match archive.entry(manifest_path) {
        Some(item) if item.size > MAXIMUM_MANIFEST_BYTES => {
            return Err(ExtractError::Asar("the release manifest is too large".into()));
        }
        Some(_) => Some(read_manifest(archive.read_file(manifest_path)?, MANIFEST_BUNDLE_PATH)?),
        None => None,
    };
    extract_bundle(bundle, manifest.as_ref(), sha256_hex(bytes))
}

pub fn extract_bundle(bundle: &[u8], manifest: Option<&Manifest>, source_sha256: String) -> Result<Profile, ExtractError> {
    if bundle.len() as u64 > MAXIMUM_BUNDLE_BYTES {
        return Err(ExtractError::Script("the bundle is too large".into()));
    }
    if let Some(expected) = manifest.and_then(|item| item.bundle_sha256.as_deref())
        && expected != sha256_hex(bundle)
    {
        return Err(ExtractError::Script("the bundle does not match its release manifest".into()));
    }
    let text = std::str::from_utf8(bundle).map_err(|_| ExtractError::Script("the bundle is not valid UTF-8".into()))?;
    run(strip_bom(text), manifest, source_sha256)
}

pub fn extract_script(source: &str) -> Result<Profile, ExtractError> {
    run(strip_bom(source), None, sha256_hex(source.as_bytes()))
}

fn strip_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

fn run(code: &str, manifest: Option<&Manifest>, source_sha256: String) -> Result<Profile, ExtractError> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("html5-extract".into())
            .stack_size(ANALYSIS_STACK)
            .spawn_scoped(scope, || analyze(code, manifest, source_sha256))
            .map_err(ExtractError::Io)?
            .join()
            .map_err(|_| ExtractError::Script("the analysis thread failed".into()))?
    })
}

fn analyze(code: &str, manifest: Option<&Manifest>, source_sha256: String) -> Result<Profile, ExtractError> {
    let allocator = Allocator::default();
    let options = ParseOptions { preserve_parens: false, ..ParseOptions::default() };
    let parsed = Parser::new(&allocator, code, SourceType::mjs()).with_options(options).parse();
    if parsed.panicked || !parsed.errors.is_empty() {
        let detail = parsed.errors.first().map_or_else(|| "parser aborted".to_owned(), |error| error.to_string());
        return Err(ExtractError::Script(format!("the bundle could not be parsed: {detail}")));
    }
    let program = Program::build(&parsed.program, code);
    let survey = registry::survey(&program);
    let found = registry::locate(&program, &survey)?;
    let contract = registry::event_contract(&program, &found)?;
    let identity = registry::identity(&program, &found)?;
    if let (Some(manifest), Some(build)) = (manifest, identity.build.as_deref())
        && manifest.release_id != build
    {
        return Err(ExtractError::Registry(format!(
            "the bundle reports build {build} but its release manifest reports {}",
            manifest.release_id
        )));
    }
    let build = identity.build.or_else(|| manifest.map(|item| item.release_id.clone()));
    let protocol = manifest.and_then(|item| item.protocol.clone()).or(identity.protocol);

    let mut by_label: HashMap<&str, u32> = HashMap::new();
    for (index, class) in program.classes.iter().enumerate() {
        if let Some(label) = &class.label {
            by_label.entry(label.as_str()).or_insert(index as u32);
        }
    }
    let reads = walker::derive_reads(&program, code);
    let mut message_classes: HashMap<u32, String> = HashMap::new();
    let mut directions: HashMap<String, Side> = HashMap::new();
    for registration in &found.registrations {
        let label = program.class(registration.class).display.clone();
        if let Some(index) = by_label.get(label.as_str()) {
            message_classes.insert(*index, label.clone());
        }
        directions.insert(label, if registration.incoming { Side::In } else { Side::Out });
    }
    let usage = walker::collect_usage(&program, &message_classes);

    let mut registrations = found.registrations.clone();
    registrations.sort_by_key(|item| item.ordinal);
    let mut messages = Vec::with_capacity(registrations.len());
    for registration in &registrations {
        let label = program.class(registration.class).display.clone();
        let message_index = by_label.get(label.as_str()).copied();
        let mut walker = Walker::new(&program, &reads);
        let mut arity = -1i32;
        let mut parser_name = None;
        let mut parser_index = None;
        if registration.incoming {
            if let Some(parser) = registry::resolve_parser(&program, &survey, &contract, registration.class) {
                let display = program.class(parser).display.clone();
                parser_index = by_label.get(display.as_str()).copied();
                parser_name = Some(display);
            }
            if let Some(parser) = parser_index
                && let Some((parse, owner)) = walker.find_method(parser, "parse", false)
            {
                walker.walk(Callable::Function(parse), Some(owner), 0, 0);
            }
        } else if let Some(message) = message_index {
            arity = 0;
            if let Some((constructor, _)) = walker.find_constructor(message) {
                arity = tree::parameter_count(&constructor.params) as i32;
                walker.walk_composer(constructor);
            }
            if let Some((array, _)) = walker.find_method(message, &found.composer_method, false) {
                walker.walk_composer(array);
            }
        } else {
            arity = 0;
        }
        let members: Vec<String> = walker::members(&program, &[message_index, parser_index])
            .into_iter()
            .map(|member| {
                if member == found.composer_method {
                    "getMessageArray".to_owned()
                } else if member == contract.getter {
                    "parserClass".to_owned()
                } else {
                    member
                }
            })
            .collect();
        messages.push(Message {
            side: if registration.incoming { Side::In } else { Side::Out },
            id: registration.id,
            ordinal: registration.ordinal as i32,
            class: label.clone(),
            parser: parser_name,
            name: None,
            name_source: None,
            tokens: walker.tokens,
            fields: walker.fields,
            usage: usage.get(&label).cloned().unwrap_or_default(),
            members,
            literals: walker.literals,
            arity,
            elements: walker.elements,
            loops: walker.loops,
            unresolved: walker.unresolved,
        });
    }
    let contexts = context::collect(&program, &directions);
    let classes = graph::classes(&program);
    Ok(Profile { platform: Platform::Html5, build, protocol, source_sha256, messages, contexts, classes })
}
