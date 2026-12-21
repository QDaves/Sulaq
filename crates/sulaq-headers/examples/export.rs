use std::path::Path;
use std::process::ExitCode;

use sulaq_headers::extract::{embedded_references, export, html5};

const USAGE: &str = "usage: export <app.asar> <threshold 0..1 or 0..100> [out.json] [--evidence]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn threshold(raw: &str) -> Result<f64, String> {
    let value: f64 = raw.trim_end_matches('%').replace(',', ".").parse().map_err(|_| format!("invalid threshold {raw}\n{USAGE}"))?;
    let value = if value > 1.0 { value / 100.0 } else { value };
    if (0.0..=1.0).contains(&value) { Ok(value) } else { Err(format!("threshold {raw} outside 0..100")) }
}

fn run(args: &[String]) -> Result<(), String> {
    let with_evidence = args.iter().any(|arg| arg == "--evidence");
    let positional: Vec<&String> = args.iter().filter(|arg| !arg.starts_with("--")).collect();
    if let Some(unknown) = args.iter().find(|arg| arg.starts_with("--") && *arg != "--evidence") {
        return Err(format!("unknown option {unknown}\n{USAGE}"));
    }
    let [asar, raw_threshold, rest @ ..] = positional.as_slice() else {
        return Err(USAGE.to_owned());
    };
    let threshold = threshold(raw_threshold)?;
    let bytes = std::fs::read(asar).map_err(|error| format!("{asar}: {error}"))?;
    let profile = html5::extract_asar(&bytes).map_err(|error| format!("{asar}: {error}"))?;
    let document = export::export(&profile, embedded_references(), threshold, with_evidence);
    let json = serde_json::to_vec_pretty(&document).map_err(|error| error.to_string())?;
    match rest.first() {
        Some(out) => {
            let out = Path::new(out.as_str());
            if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
            }
            let temp = out.with_extension("partial");
            std::fs::write(&temp, &json).map_err(|error| format!("{}: {error}", temp.display()))?;
            std::fs::rename(&temp, out).map_err(|error| format!("{}: {error}", out.display()))?;
            let evidence = document.stats.evidence.as_ref().map(|evidence| format!(", evidence {evidence:?}")).unwrap_or_default();
            eprintln!(
                "{}: {}/{} named (in {}/{}, out {}/{}) at >= {}, AIR {}{evidence}",
                out.display(),
                document.stats.mapped,
                document.stats.total,
                document.stats.incoming_mapped,
                document.stats.incoming_total,
                document.stats.outgoing_mapped,
                document.stats.outgoing_total,
                document.threshold,
                document.air_reference_build.as_deref().unwrap_or("-"),
            );
        }
        None => println!("{}", String::from_utf8_lossy(&json)),
    }
    Ok(())
}
