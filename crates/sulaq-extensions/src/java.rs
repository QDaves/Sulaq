use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

const LEGACY_PREFIX: &str = "1.8.0_";
const LEGACY_BUILD_MAX: u32 = 441;
const MODERN_MAJOR_MIN: u32 = 21;
const DISCOVERY_TTL: Duration = Duration::from_secs(60);
const VENDOR_DIRS: &[&str] = &[
    "Java",
    "Eclipse Adoptium",
    "Microsoft",
    "BellSoft",
    "Liberica",
    "Zulu",
    "Azul",
    "Amazon Corretto",
    "Semeru",
    "AdoptOpenJDK",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Install {
    home: PathBuf,
    version: String,
    has_javafx: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JarProfile {
    uses_javafx: bool,
    built_for_java8: bool,
    min_java_major: u32,
}

struct CachedPathJava {
    checked: Instant,
    info: Option<(u32, bool)>,
}

struct CachedInstalls {
    checked: Instant,
    list: Vec<Install>,
}

struct JarCacheEntry {
    len: u64,
    modified: Option<SystemTime>,
    profile: JarProfile,
}

impl Install {
    fn binary(&self) -> PathBuf {
        let name = if cfg!(windows) { "java.exe" } else { "java" };
        self.home.join("bin").join(name)
    }

    fn major(&self) -> Option<u32> {
        let head = self.version.split(['.', '_', '-', '+']).next()?;
        let major: u32 = head.parse().ok()?;
        if major == 1 {
            self.version.split('.').nth(1)?.parse().ok()
        } else {
            Some(major)
        }
    }

    fn legacy_build(&self) -> Option<u32> {
        self.version.strip_prefix(LEGACY_PREFIX)?.parse().ok()
    }

    fn is_jdk(&self) -> bool {
        self.home
            .file_name()
            .is_some_and(|name| name.to_string_lossy().to_ascii_lowercase().contains("jdk"))
    }
}

pub fn java_for_jar(jar: &Path) -> Option<PathBuf> {
    let profile = inspect_jar(jar);
    let installs = discovered(false);
    pick_java(&installs, profile).map(Install::binary)
}

pub fn jar_requirements(jar: &Path) -> (u32, bool) {
    let profile = inspect_jar(jar);
    (profile.min_java_major, profile.uses_javafx)
}

pub fn recommended_lts(min_major: u32) -> u32 {
    match min_major {
        ..=11 => 11,
        12..=17 => 17,
        18..=21 => 21,
        _ => 25,
    }
}

pub fn lts_for_class_version(class_major: u32) -> u32 {
    recommended_lts(class_major.saturating_sub(44))
}

pub fn has_compatible_runtime(min_major: u32, need_javafx: bool) -> bool {
    if matches_runtime(&discovered(false), min_major, need_javafx) {
        return true;
    }
    if probe_path_java(false).is_some_and(|(major, has_fx)| major >= min_major && (!need_javafx || has_fx)) {
        return true;
    }
    if matches_runtime(&discovered(true), min_major, need_javafx) {
        return true;
    }
    probe_path_java(true).is_some_and(|(major, has_fx)| major >= min_major && (!need_javafx || has_fx))
}

fn matches_runtime(found: &[Install], min_major: u32, need_javafx: bool) -> bool {
    found.iter().any(|install| {
        install.major().is_some_and(|major| major >= min_major) && (!need_javafx || install.has_javafx)
    })
}

fn probe_path_java(refresh: bool) -> Option<(u32, bool)> {
    static CACHE: OnceLock<Mutex<Option<CachedPathJava>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if !refresh
        && let Ok(guard) = cache.lock()
        && let Some(entry) = guard.as_ref()
        && entry.checked.elapsed() < DISCOVERY_TTL
    {
        return entry.info;
    }
    let probed = probe_path_java_uncached();
    if let Ok(mut guard) = cache.lock() {
        *guard = Some(CachedPathJava {
            checked: Instant::now(),
            info: probed,
        });
    }
    probed
}

fn probe_path_java_uncached() -> Option<(u32, bool)> {
    let props = std::process::Command::new("java")
        .args(["-XshowSettings:properties", "-version"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&props.stderr);
    let mut home = None;
    let mut version = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("java.home = ") {
            home = Some(val.trim().to_owned());
        } else if let Some(val) = trimmed.strip_prefix("java.specification.version = ") {
            version = Some(val.trim().to_owned());
        } else if version.is_none()
            && let Some(val) = trimmed.strip_prefix("java.version = ")
        {
            version = Some(val.trim().to_owned());
        }
    }
    let major = version.as_deref().and_then(parse_major)?;
    let mut has_fx = home.as_deref().is_some_and(|dir| {
        let path = Path::new(dir);
        let release = fs::read_to_string(path.join("release")).unwrap_or_default();
        detect_javafx(path, &release)
    });
    if !has_fx
        && let Ok(output) = std::process::Command::new("java")
            .args(["--list-modules"])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
        && output.status.success()
    {
        let modules = String::from_utf8_lossy(&output.stdout);
        has_fx = modules.contains("javafx.base") || modules.contains("javafx.controls");
    }
    Some((major, has_fx))
}

fn parse_major(version: &str) -> Option<u32> {
    let head = version.split(['.', '_', '-', '+']).next()?;
    let major: u32 = head.parse().ok()?;
    if major == 1 {
        version.split('.').nth(1)?.parse().ok()
    } else {
        Some(major)
    }
}

fn discovered(refresh: bool) -> Vec<Install> {
    static CACHE: OnceLock<Mutex<Option<CachedInstalls>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if !refresh
        && let Ok(guard) = cache.lock()
        && let Some(entry) = guard.as_ref()
        && entry.checked.elapsed() < DISCOVERY_TTL
    {
        return entry.list.clone();
    }
    let mut candidates = installs();
    if let Some(home) = std::env::var_os("JAVA_HOME") {
        candidates.extend(read_install(Path::new(&home)));
    }
    let mut unique = Vec::new();
    for install in candidates {
        if install.binary().is_file() && !unique.iter().any(|known: &Install| known.home == install.home) {
            unique.push(install);
        }
    }
    if let Ok(mut guard) = cache.lock() {
        *guard = Some(CachedInstalls {
            checked: Instant::now(),
            list: unique.clone(),
        });
    }
    unique
}

fn pick_java(candidates: &[Install], profile: JarProfile) -> Option<&Install> {
    let min_major = profile.min_java_major.max(8);
    let compatible = |install: &&Install| install.major().is_some_and(|major| major >= min_major);
    if profile.uses_javafx {
        if profile.built_for_java8 && min_major <= 8 {
            if let Some(found) = candidates
                .iter()
                .filter(|install| compatible(install) && install.has_javafx && install.major() == Some(8))
                .max_by_key(|install| {
                    let preferred = install.legacy_build().is_some_and(|build| build <= LEGACY_BUILD_MAX);
                    (preferred, install.legacy_build(), install.is_jdk())
                })
            {
                return Some(found);
            }
            if let Some(found) = candidates
                .iter()
                .filter(|install| compatible(install) && install.has_javafx)
                .max_by_key(|install| (install.major(), install.is_jdk()))
            {
                return Some(found);
            }
            return candidates
                .iter()
                .filter(|install| {
                    compatible(install) && install.legacy_build().is_some_and(|build| build <= LEGACY_BUILD_MAX)
                })
                .max_by_key(|install| (install.legacy_build(), install.is_jdk()));
        }
        if let Some(found) = candidates
            .iter()
            .filter(|install| compatible(install) && install.has_javafx && install.major().is_some_and(|major| major >= 11))
            .max_by_key(|install| (install.major(), install.is_jdk()))
        {
            return Some(found);
        }
        if let Some(found) = candidates
            .iter()
            .filter(|install| compatible(install) && install.has_javafx)
            .max_by_key(|install| (install.major(), install.is_jdk()))
        {
            return Some(found);
        }
    }
    candidates
        .iter()
        .filter(|install| install.major().is_some_and(|major| major >= min_major.max(MODERN_MAJOR_MIN)))
        .max_by_key(|install| (install.major(), install.is_jdk()))
        .or_else(|| {
            candidates
                .iter()
                .filter(compatible)
                .max_by_key(|install| (install.major(), install.is_jdk()))
        })
}

fn installs() -> Vec<Install> {
    collections()
        .into_iter()
        .filter_map(|collection| fs::read_dir(collection).ok())
        .flatten()
        .flatten()
        .filter_map(|entry| read_install(&entry.path()))
        .collect()
}

fn collections() -> Vec<PathBuf> {
    if cfg!(windows) {
        let mut roots: Vec<PathBuf> = Vec::new();
        for root in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"]
            .iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
        {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
        roots
            .iter()
            .flat_map(|root| VENDOR_DIRS.iter().map(move |vendor| root.join(vendor)))
            .collect()
    } else if cfg!(target_os = "macos") {
        let mut dirs = vec![
            PathBuf::from("/Library/Java/JavaVirtualMachines"),
            PathBuf::from("/opt/homebrew/opt"),
            PathBuf::from("/usr/local/opt"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            let base = PathBuf::from(home);
            dirs.push(base.join("Library/Java/JavaVirtualMachines"));
            dirs.push(base.join(".sdkman/candidates/java"));
            dirs.push(base.join(".jenv/versions"));
        }
        dirs
    } else {
        let mut dirs = vec![PathBuf::from("/usr/lib/jvm"), PathBuf::from("/usr/lib64/jvm")];
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(PathBuf::from(home).join(".sdkman/candidates/java"));
        }
        dirs
    }
}

fn read_install(entry: &Path) -> Option<Install> {
    let home = if entry.join("Contents/Home/release").is_file() {
        entry.join("Contents/Home")
    } else if entry.join("libexec/openjdk.jdk/Contents/Home/release").is_file() {
        entry.join("libexec/openjdk.jdk/Contents/Home")
    } else if entry.join("release").is_file() {
        entry.to_path_buf()
    } else {
        return None;
    };
    let release = fs::read_to_string(home.join("release")).ok()?;
    let version = release.lines().find_map(|line| {
        let value = line.strip_prefix("JAVA_VERSION=")?;
        Some(value.trim().trim_matches('"').to_owned())
    })?;
    let has_javafx = detect_javafx(&home, &release);
    Some(Install {
        home,
        version,
        has_javafx,
    })
}

fn detect_javafx(home: &Path, release: &str) -> bool {
    if release.contains("javafx.base") || release.contains("javafx.controls") {
        return true;
    }
    [
        "jre/lib/ext/jfxrt.jar",
        "lib/ext/jfxrt.jar",
        "lib/javafx.properties",
        "jmods/javafx.base.jmod",
    ]
    .iter()
    .any(|rel| home.join(rel).is_file())
}

fn inspect_jar(jar: &Path) -> JarProfile {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, JarCacheEntry>>> = OnceLock::new();
    let stamp = fs::metadata(jar)
        .ok()
        .map(|meta| (meta.len(), meta.modified().ok()));
    if let Some((len, modified)) = stamp
        && let Ok(guard) = CACHE.get_or_init(|| Mutex::new(HashMap::new())).lock()
        && let Some(entry) = guard.get(jar)
        && entry.len == len
        && entry.modified == modified
    {
        return entry.profile;
    }
    let profile = inspect_jar_uncached(jar);
    if let Some((len, modified)) = stamp
        && let Ok(mut guard) = CACHE.get_or_init(|| Mutex::new(HashMap::new())).lock()
    {
        guard.insert(jar.to_path_buf(), JarCacheEntry { len, modified, profile });
    }
    profile
}

fn inspect_jar_uncached(jar: &Path) -> JarProfile {
    let Ok(file) = File::open(jar) else {
        return JarProfile {
            uses_javafx: false,
            built_for_java8: false,
            min_java_major: 8,
        };
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return JarProfile {
            uses_javafx: false,
            built_for_java8: false,
            min_java_major: 8,
        };
    };
    let built_for_java8 = match archive.by_name("META-INF/MANIFEST.MF") {
        Ok(mut entry) => {
            let mut manifest = String::new();
            if entry.read_to_string(&mut manifest).is_err() {
                false
            } else {
                manifest
                    .lines()
                    .find_map(|line| line.strip_prefix("Build-Jdk:").map(str::trim))
                    .is_none_or(|jdk| jdk.starts_with("1.8"))
            }
        }
        Err(_) => true,
    };
    let mut bundles_javafx = false;
    let mut references_javafx = false;
    let mut max_class_major: u16 = 0;
    let mut sampled = 0usize;
    for idx in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(idx) else {
            continue;
        };
        let name = entry.name().to_owned();
        if name == "javafx/application/Application.class" {
            bundles_javafx = true;
        }
        if name.ends_with(".fxml")
            || name == "gearth/extensions/ExtensionFormCreator.class"
            || name.starts_with("gearth/ui/")
        {
            references_javafx = true;
        }
        if name.ends_with(".class")
            && !name.starts_with("META-INF/versions/")
            && name != "module-info.class"
            && sampled < 64
        {
            let mut header = [0u8; 8];
            if entry.read_exact(&mut header).is_ok() && header[0..4] == [0xCA, 0xFE, 0xBA, 0xBE] {
                let major = u16::from_be_bytes([header[6], header[7]]);
                if (45..=90).contains(&major) {
                    max_class_major = max_class_major.max(major);
                    sampled += 1;
                }
            }
        }
    }
    let min_java_major = if max_class_major >= 52 {
        u32::from(max_class_major - 44)
    } else {
        8
    };
    JarProfile {
        uses_javafx: !bundles_javafx && references_javafx,
        built_for_java8: built_for_java8 && min_java_major <= 8,
        min_java_major,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jdk(home: &str, version: &str, has_javafx: bool) -> Install {
        Install {
            home: PathBuf::from(home),
            version: version.to_owned(),
            has_javafx,
        }
    }

    #[test]
    fn picks_javafx_jdk_over_newer_headless_jdk() {
        let list = vec![
            jdk("/Library/Java/temurin-24.jdk", "24.0.1", false),
            jdk("/Library/Java/zulu-11-fx.jdk", "11.0.25", true),
        ];
        let chosen = pick_java(
            &list,
            JarProfile {
                uses_javafx: true,
                built_for_java8: false,
                min_java_major: 11,
            },
        );
        assert_eq!(chosen.map(|i| i.version.as_str()), Some("11.0.25"));
    }

    #[test]
    fn picks_legacy_java8_fx_for_java8_fxml_jar() {
        let list = vec![
            jdk("/Library/Java/temurin-21.jdk", "21.0.4", false),
            jdk("/Library/Java/zulu-8.jdk", "1.8.0_401", true),
            jdk("/Library/Java/liberica-17-full.jdk", "17.0.12", true),
        ];
        let chosen = pick_java(
            &list,
            JarProfile {
                uses_javafx: true,
                built_for_java8: true,
                min_java_major: 8,
            },
        );
        assert_eq!(chosen.map(|i| i.version.as_str()), Some("1.8.0_401"));
    }

    #[test]
    fn falls_back_to_modern_fx_when_no_java8_installed() {
        let list = vec![
            jdk("/Library/Java/temurin-24.jdk", "24.0.1", false),
            jdk("/Library/Java/liberica-21-full.jdk", "21.0.5", true),
        ];
        let chosen = pick_java(
            &list,
            JarProfile {
                uses_javafx: true,
                built_for_java8: true,
                min_java_major: 8,
            },
        );
        assert_eq!(chosen.map(|i| i.version.as_str()), Some("21.0.5"));
    }

    #[test]
    fn picks_newest_modern_jdk_when_no_javafx_needed() {
        let list = vec![
            jdk("/Library/Java/temurin-24.jdk", "24.0.1", false),
            jdk("/Library/Java/zulu-11-fx.jdk", "11.0.25", true),
        ];
        let chosen = pick_java(
            &list,
            JarProfile {
                uses_javafx: false,
                built_for_java8: false,
                min_java_major: 11,
            },
        );
        assert_eq!(chosen.map(|i| i.version.as_str()), Some("24.0.1"));
    }

    #[test]
    fn rejects_java11_for_java21_jar() {
        let list = vec![jdk("/Library/Java/liberica-11-full.jdk", "11.0.33", true)];
        let chosen = pick_java(
            &list,
            JarProfile {
                uses_javafx: true,
                built_for_java8: false,
                min_java_major: 21,
            },
        );
        assert!(chosen.is_none());
    }

    #[test]
    fn maps_class_versions_to_matching_lts() {
        assert_eq!(lts_for_class_version(52), 11);
        assert_eq!(lts_for_class_version(55), 11);
        assert_eq!(lts_for_class_version(61), 17);
        assert_eq!(lts_for_class_version(65), 21);
        assert_eq!(lts_for_class_version(69), 25);
    }
}
