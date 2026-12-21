use super::super::Side;

const CLEAN: &[(&str, f64)] = &[
    ("in|ctx_group:sig", 0.875),
    ("in|ctx_owner1", 0.75),
    ("in|ctx_rr", 0.8333),
    ("in|ctx_seq1:sig", 0.9375),
    ("in|ctx_single:sig", 0.8333),
    ("in|ctx_sites", 0.9444),
    ("in|ident_strong", 0.9972),
    ("in|ident_weak", 0.9882),
    ("in|residual_unique", 0.95),
    ("in|unique_strict", 0.998),
    ("out|ctx_group:sig", 0.95),
    ("out|ctx_owner1", 0.8571),
    ("out|ctx_seq1:sig", 0.9),
    ("out|ctx_single:order", 0.9737),
    ("out|ctx_single:shape", 0.9877),
    ("out|ctx_single:sig", 0.9828),
    ("out|ctx_sites", 0.975),
    ("out|ident_strong", 0.9972),
    ("out|ident_weak", 0.995),
    ("out|residual_unique", 0.9),
    ("out|unique_literals", 0.875),
];

const MEASURED: &[(&str, u32, u32, u32)] = &[
    ("in|ident_strong", 4850, 0, 243),
    ("in|ident_weak", 530, 0, 27),
    ("in|residual_unique", 20, 0, 1),
    ("in|unique_strict", 5020, 0, 251),
    ("out|ident_strong", 4390, 0, 220),
    ("out|ident_weak", 2090, 0, 105),
    ("out|residual_unique", 40, 0, 2),
    ("out|unique_literals", 60, 0, 3),
];

const NOISY: &[(&str, u32, u32, f64)] = &[
    ("in|ctx_drift", 41, 0, 0.9767),
    ("in|ctx_group:sig", 63, 2, 0.9552),
    ("in|ctx_owner1", 12, 0, 0.9286),
    ("in|ctx_rr", 20, 0, 0.9545),
    ("in|ctx_seq1:sig", 51, 0, 0.9811),
    ("in|ctx_single:sig", 30, 0, 0.9688),
    ("in|ctx_sites", 85, 0, 0.9885),
    ("in|ident_strong", 1765, 3, 0.9977),
    ("in|ident_weak", 389, 0, 0.9974),
    ("in|residual_unique", 43, 8, 0.8302),
    ("in|unique_flat", 0, 2, 0.25),
    ("in|unique_nocond", 0, 2, 0.25),
    ("in|unique_strict", 2538, 4, 0.998),
    ("out|ctx_group:sig", 106, 0, 0.9907),
    ("out|ctx_owner1", 33, 0, 0.9714),
    ("out|ctx_seq1:sig", 21, 0, 0.9565),
    ("out|ctx_single:order", 104, 1, 0.9813),
    ("out|ctx_single:rr", 3, 0, 0.8),
    ("out|ctx_single:shape", 484, 0, 0.9979),
    ("out|ctx_single:sig", 315, 0, 0.9968),
    ("out|ctx_sites", 210, 2, 0.986),
    ("out|ident_strong", 1909, 0, 0.9995),
    ("out|ident_weak", 1101, 0, 0.9991),
    ("out|residual_unique", 51, 0, 0.9811),
    ("out|unique_literals", 32, 0, 0.9706),
];

pub fn proven(side: Side, method: &str) -> bool {
    let base = method.trim_end_matches('+');
    if base == "anchor" {
        return true;
    }
    if base.contains("order") {
        return false;
    }
    let key = format!("{}|{base}", side.as_str());
    MEASURED.iter().any(|(label, _, wrong, distinct)| *label == key && *wrong == 0 && *distinct >= 100)
}

fn cap(method: &str) -> f64 {
    match method {
        "anchor" => 0.999,
        "unique_strict" => 0.99,
        "unique_nocond" | "ident_strong" => 0.97,
        "ident_weak" => 0.93,
        "unique_flat" | "unique_literals" => 0.9,
        "residual_unique" => 0.85,
        _ => 0.5,
    }
}

pub fn confidence(side: Side, method: &str) -> f64 {
    let multi = method.ends_with('+');
    let base = method.trim_end_matches('+');
    if base == "anchor" {
        return cap("anchor");
    }
    let key = format!("{}|{base}", side.as_str());
    if base.starts_with("ctx_") {
        let limit = if multi { 0.95 } else { 0.93 };
        if base.ends_with(":rr") || base == "ctx_rr" {
            let (ok, wrong) = NOISY
                .iter()
                .filter(|(label, ..)| label.ends_with("ctx_rr") || label.ends_with(":rr"))
                .fold((0u32, 0u32), |total, (_, ok, wrong, _)| (total.0 + ok, total.1 + wrong));
            return (f64::from(ok + 1) / f64::from(ok + wrong + 2)).min(limit);
        }
        let precision = NOISY.iter().find(|(label, ..)| *label == key).map_or(0.5, |(.., precision)| *precision);
        return precision.min(limit);
    }
    let precision = CLEAN.iter().find(|(label, _)| *label == key).map_or(0.5, |(_, precision)| *precision);
    precision.min(cap(base))
}
