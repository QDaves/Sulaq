use std::collections::{BTreeSet, HashMap, HashSet};

use super::super::{MethodContext, Side};
use super::calibration::confidence;
use super::common::{Dictionary, Key, Pairs, compatible, compatible_tokens, is_obfuscated_h5};
use super::engine::Table;
use super::sequence::{lcs_pairs, similarity};

type MethodId = usize;
type OwnerId = usize;

#[derive(Debug, Clone)]
struct Site {
    key: Key,
    argc: u32,
    args: Vec<String>,
}

#[derive(Debug, Clone)]
struct Method {
    owner: OwnerId,
    name: String,
    seq: Vec<Site>,
    literals: BTreeSet<String>,
    params: u32,
}

type Shape = (u32, Vec<(Side, u32)>);
type GroupKey<'g> = (Side, &'g str, u32);

impl Method {
    fn shape(&self) -> Shape {
        let mut sites: Vec<(Side, u32)> = self.seq.iter().map(|site| (site.key.0, site.argc)).collect();
        sites.sort_unstable();
        (self.params, sites)
    }
}

struct Graph {
    methods: Vec<Method>,
    method_index: HashMap<(OwnerId, String), MethodId>,
    owners: Vec<String>,
    owner_index: HashMap<String, OwnerId>,
    owner_methods: Vec<Vec<MethodId>>,
    locations: HashMap<Key, BTreeSet<OwnerId>>,
    literal_index: HashMap<String, BTreeSet<MethodId>>,
    literal_order: Vec<String>,
    methods_by_name: HashMap<String, BTreeSet<OwnerId>>,
    method_name_order: Vec<String>,
}

fn trivial_literal(literal: &str) -> bool {
    let stripped = literal.trim();
    stripped.chars().count() < 4
        || !stripped.chars().any(char::is_alphabetic)
        || is_obfuscated_h5(stripped)
        || stripped.starts_with("_-")
}

impl Graph {
    fn new(table: &Table<'_>, rows: &[MethodContext]) -> Self {
        let mut by_class: HashMap<&str, Vec<Key>> = HashMap::new();
        for key in &table.order {
            if let Some(message) = table.get(key) {
                by_class.entry(message.class.as_str()).or_default().push(*key);
            }
        }
        let mut graph = Graph {
            methods: Vec::new(),
            method_index: HashMap::new(),
            owners: Vec::new(),
            owner_index: HashMap::new(),
            owner_methods: Vec::new(),
            locations: HashMap::new(),
            literal_index: HashMap::new(),
            literal_order: Vec::new(),
            methods_by_name: HashMap::new(),
            method_name_order: Vec::new(),
        };
        for row in rows {
            let seq: Vec<Site> = row
                .seq
                .iter()
                .filter_map(|site| match by_class.get(site.class.as_str()).map(Vec::as_slice) {
                    Some([key]) => Some(Site {
                        key: *key,
                        argc: site.argc,
                        args: site
                            .args
                            .iter()
                            .filter(|name| !matches!(name.as_str(), "bind" | "call" | "apply"))
                            .cloned()
                            .collect(),
                    }),
                    _ => None,
                })
                .collect();
            let owner = match graph.owner_index.get(&row.owner) {
                Some(&owner) => owner,
                None => {
                    graph.owners.push(row.owner.clone());
                    graph.owner_methods.push(Vec::new());
                    graph.owner_index.insert(row.owner.clone(), graph.owners.len() - 1);
                    graph.owners.len() - 1
                }
            };
            for site in &seq {
                graph.locations.entry(site.key).or_default().insert(owner);
            }
            let lookup = (owner, row.method.clone());
            match graph.method_index.get(&lookup) {
                Some(&method) => {
                    let existing = &mut graph.methods[method];
                    existing.seq.extend(seq);
                    existing.literals.extend(row.literals.iter().cloned());
                }
                None => {
                    graph.methods.push(Method {
                        owner,
                        name: row.method.clone(),
                        seq,
                        literals: row.literals.iter().cloned().collect(),
                        params: row.params,
                    });
                    let method = graph.methods.len() - 1;
                    graph.method_index.insert(lookup, method);
                    graph.owner_methods[owner].push(method);
                    let entry = graph.methods_by_name.entry(row.method.clone()).or_default();
                    if entry.is_empty() {
                        graph.method_name_order.push(row.method.clone());
                    }
                    entry.insert(owner);
                }
            }
        }
        for (method, info) in graph.methods.iter().enumerate() {
            for literal in &info.literals {
                if trivial_literal(literal) {
                    continue;
                }
                let entry = graph.literal_index.entry(literal.clone()).or_default();
                if entry.is_empty() {
                    graph.literal_order.push(literal.clone());
                }
                entry.insert(method);
            }
        }
        graph
    }

    fn method(&self, owner: OwnerId, name: &str) -> Option<MethodId> {
        self.method_index.get(&(owner, name.to_owned())).copied()
    }
}

pub struct Context<'a> {
    reference: &'a Table<'a>,
    target: &'a Table<'a>,
    reference_graph: Graph,
    target_graph: Graph,
}

#[derive(Debug, Default)]
struct Votes {
    order: Vec<Key>,
    counts: HashMap<Key, Vec<(Key, u32)>>,
    labels: HashMap<(Key, Key), BTreeSet<String>>,
}

impl Votes {
    fn add(&mut self, target: Key, reference: Key, label: String) {
        let entry = self.counts.entry(target).or_default();
        if entry.is_empty() {
            self.order.push(target);
        }
        match entry.iter_mut().find(|(key, _)| *key == reference) {
            Some((_, count)) => *count += 1,
            None => entry.push((reference, 1)),
        }
        self.labels.entry((target, reference)).or_default().insert(label);
    }
}

fn mutual_best<K: Copy + Eq + std::hash::Hash>(votes: &[((K, K), f64)], threshold: f64) -> Vec<(K, K)> {
    struct Best<K> {
        value: f64,
        other: K,
        tied: bool,
    }
    let mut best_left: Vec<K> = Vec::new();
    let mut left: HashMap<K, Best<K>> = HashMap::new();
    let mut right: HashMap<K, Best<K>> = HashMap::new();
    for &((x, y), value) in votes {
        for (table, key, other, order) in [(&mut left, x, y, true), (&mut right, y, x, false)] {
            match table.get_mut(&key) {
                Some(best) if value < best.value => {}
                Some(best) if value == best.value => best.tied = true,
                Some(best) => *best = Best { value, other, tied: false },
                None => {
                    table.insert(key, Best { value, other, tied: false });
                    if order {
                        best_left.push(key);
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for x in best_left {
        let Some(best) = left.get(&x) else { continue };
        if best.tied || best.value < threshold {
            continue;
        }
        if let Some(back) = right.get(&best.other)
            && back.other == x
            && !back.tied
        {
            out.push((x, best.other));
        }
    }
    out
}

struct OrderedVotes<K> {
    order: Vec<K>,
    values: HashMap<K, f64>,
}

impl<K: Copy + Eq + std::hash::Hash> OrderedVotes<K> {
    fn new() -> Self {
        Self { order: Vec::new(), values: HashMap::new() }
    }

    fn add(&mut self, key: K, value: f64) {
        match self.values.get_mut(&key) {
            Some(existing) => *existing += value,
            None => {
                self.values.insert(key, value);
                self.order.push(key);
            }
        }
    }

    fn set(&mut self, key: K, value: f64) {
        if self.values.insert(key, value).is_none() {
            self.order.push(key);
        }
    }

    fn entries(&self) -> Vec<(K, f64)> {
        self.order.iter().filter_map(|key| self.values.get(key).map(|value| (*key, *value))).collect()
    }
}

fn dedupe(seq: &[Site]) -> Vec<&Site> {
    let mut seen = HashSet::new();
    seq.iter().filter(|site| seen.insert(site.key)).collect()
}

fn rule_rank(label: &str) -> u32 {
    match label.split_once(':') {
        Some((rule, provenance)) => {
            let rule = match rule {
                "single" => 0,
                "group" => 1,
                "seq1" => 2,
                "seqn" => 3,
                _ => 6,
            };
            let provenance = match provenance {
                "sig" | "rr" => 0,
                "shape" => 1,
                "order" => 2,
                _ => 4,
            };
            rule + provenance
        }
        None => match label {
            "rr" | "sites" => 1,
            _ => 5,
        },
    }
}

fn drift_compatible(left: &str, right: &str) -> bool {
    let left = left.replace('?', "");
    let right = right.replace('?', "");
    if left.chars().count().min(right.chars().count()) < 2 {
        return false;
    }
    similarity(&left, &right) >= 0.85
}

pub struct Accepted {
    pub reference: Key,
    pub label: String,
}

impl<'a> Context<'a> {
    pub fn new(
        reference: &'a Table<'a>,
        target: &'a Table<'a>,
        reference_rows: &[MethodContext],
        target_rows: &[MethodContext],
    ) -> Self {
        Self {
            reference_graph: Graph::new(reference, reference_rows),
            target_graph: Graph::new(target, target_rows),
            reference,
            target,
        }
    }

    fn tokens_equal(&self, target: &Key, reference: &Key) -> bool {
        self.target.tokens(target) == self.reference.tokens(reference)
    }

    fn compat(&self, target: &Key, reference: &Key) -> bool {
        if target.0 != reference.0 {
            return false;
        }
        let (Some(left), Some(right)) = (self.reference.get(reference), self.target.get(target)) else {
            return false;
        };
        match target.0 {
            Side::In => {
                compatible_tokens(&left.tokens, &right.tokens) >= 2 || left.tokens.is_empty() && right.tokens.is_empty()
            }
            Side::Out => compatible(left, right) >= 3,
        }
    }

    fn group_key<'t>(&self, site: &Site, table: &'t Table<'t>) -> GroupKey<'t> {
        match site.key.0 {
            Side::In => (Side::In, table.tokens(&site.key), 0),
            Side::Out => (Side::Out, "", site.argc),
        }
    }

    pub fn round(&self, pairs: &Pairs, dictionary: &Dictionary, target_plain: &HashSet<String>) -> Vec<(Key, Accepted)> {
        let a = &self.reference_graph;
        let t = &self.target_graph;
        let inverse = pairs.inverse();
        let translate = |name: &str| -> Option<String> { dictionary.translate_one(name, target_plain).map(str::to_owned) };

        let mut owner_votes: OrderedVotes<(OwnerId, OwnerId)> = OrderedVotes::new();
        for (target_key, reference_key) in pairs.iter() {
            let (Some(target_owners), Some(reference_owners)) =
                (t.locations.get(&target_key), a.locations.get(&reference_key))
            else {
                continue;
            };
            if target_owners.is_empty() || reference_owners.is_empty() {
                continue;
            }
            let weight = 1.0 / target_owners.len().max(reference_owners.len()) as f64;
            for &x in target_owners {
                for &y in reference_owners {
                    owner_votes.add((x, y), weight);
                }
            }
        }
        for (reference_owner, name) in a.owners.iter().enumerate() {
            if let Some(translated) = translate(name)
                && let Some(&target_owner) = t.owner_index.get(&translated)
            {
                owner_votes.add((target_owner, reference_owner), 2.0);
            }
        }
        for name in &a.method_name_order {
            let Some(reference_owners) = a.methods_by_name.get(name) else { continue };
            if name.starts_with('<') || reference_owners.len() > 2 {
                continue;
            }
            let Some(translated) = translate(name) else { continue };
            let target_owners = t.methods_by_name.get(&translated);
            let target_count = target_owners.map_or(0, BTreeSet::len);
            if target_count > 2 {
                continue;
            }
            let Some(target_owners) = target_owners else { continue };
            let weight = 1.0 / reference_owners.len().max(target_count) as f64;
            for &y in reference_owners {
                for &x in target_owners {
                    owner_votes.add((x, y), weight);
                }
            }
        }
        let mut rare_links: BTreeSet<(MethodId, MethodId)> = BTreeSet::new();
        for literal in &t.literal_order {
            let Some(target_methods) = t.literal_index.get(literal) else { continue };
            if let Some(reference_methods) = a.literal_index.get(literal)
                && target_methods.len() == 1
                && reference_methods.len() == 1
                && let (Some(&x), Some(&y)) = (target_methods.first(), reference_methods.first())
            {
                rare_links.insert((x, y));
            }
        }
        for &(x, y) in &rare_links {
            owner_votes.add((t.methods[x].owner, a.methods[y].owner), 1.0);
        }
        let owner_map: Vec<(OwnerId, OwnerId)> = mutual_best(&owner_votes.entries(), 1.5);
        let owner_lookup: HashMap<OwnerId, OwnerId> = owner_map.iter().copied().collect();
        let reverse_owner: HashMap<OwnerId, OwnerId> = owner_map.iter().map(|&(x, y)| (y, x)).collect();

        let mut target_sites: HashMap<Key, Vec<(MethodId, &[String])>> = HashMap::new();
        for (method, info) in t.methods.iter().enumerate() {
            for site in &info.seq {
                target_sites.entry(site.key).or_default().push((method, &site.args));
            }
        }
        let mut reference_sites: HashMap<Key, Vec<(MethodId, &[String])>> = HashMap::new();
        for (method, info) in a.methods.iter().enumerate() {
            for site in &info.seq {
                reference_sites.entry(site.key).or_default().push((method, &site.args));
            }
        }
        let mut callback_links: HashSet<(MethodId, MethodId)> = HashSet::new();
        for (target_key, reference_key) in pairs.iter() {
            if target_key.0 != Side::In {
                continue;
            }
            for &(target_method, target_args) in target_sites.get(&target_key).map_or(&[][..], Vec::as_slice) {
                for &(reference_method, reference_args) in reference_sites.get(&reference_key).map_or(&[][..], Vec::as_slice) {
                    let target_owner = t.methods[target_method].owner;
                    let reference_owner = a.methods[reference_method].owner;
                    if owner_lookup.get(&target_owner) != Some(&reference_owner) {
                        continue;
                    }
                    let (Some(target_callback), Some(reference_callback)) = (target_args.last(), reference_args.last()) else {
                        continue;
                    };
                    if let (Some(x), Some(y)) =
                        (t.method(target_owner, target_callback), a.method(reference_owner, reference_callback))
                    {
                        callback_links.insert((x, y));
                    }
                }
            }
        }

        let mut method_votes: OrderedVotes<(MethodId, MethodId)> = OrderedVotes::new();
        for &(target_owner, reference_owner) in &owner_map {
            for &x in &t.owner_methods[target_owner] {
                let target_messages: HashSet<Key> = t.methods[x].seq.iter().map(|site| site.key).collect();
                for &y in &a.owner_methods[reference_owner] {
                    let shared: HashSet<Key> = a.methods[y]
                        .seq
                        .iter()
                        .filter(|site| inverse.get(&site.key).is_some_and(|mapped| target_messages.contains(mapped)))
                        .map(|site| site.key)
                        .collect();
                    let mut score = 2 * shared.len().min(3);
                    if translate(&a.methods[y].name).as_deref() == Some(t.methods[x].name.as_str()) {
                        score += 3;
                    }
                    if callback_links.contains(&(x, y)) {
                        score += 3;
                    }
                    if rare_links.contains(&(x, y)) {
                        score += 2;
                    }
                    if score > 0 {
                        method_votes.set((x, y), score as f64);
                    }
                }
            }
        }
        let mut method_order: Vec<MethodId> = Vec::new();
        let mut method_map: HashMap<MethodId, MethodId> = HashMap::new();
        let mut reverse_methods: HashMap<MethodId, MethodId> = HashMap::new();
        let mut provenance: HashMap<MethodId, &'static str> = HashMap::new();
        let mut link = |x: MethodId, y: MethodId, kind: &'static str, map: &mut HashMap<MethodId, MethodId>, back: &mut HashMap<MethodId, MethodId>| {
            if map.insert(x, y).is_none() {
                method_order.push(x);
            }
            back.insert(y, x);
            provenance.insert(x, kind);
        };
        for (x, y) in mutual_best(&method_votes.entries(), 2.0) {
            link(x, y, "sig", &mut method_map, &mut reverse_methods);
        }

        for &(target_owner, reference_owner) in &owner_map {
            let mut target_shapes: Vec<(Shape, Vec<MethodId>)> = Vec::new();
            for &x in &t.owner_methods[target_owner] {
                if t.methods[x].seq.is_empty() || method_map.contains_key(&x) {
                    continue;
                }
                let shape = t.methods[x].shape();
                match target_shapes.iter_mut().find(|(known, _)| *known == shape) {
                    Some((_, list)) => list.push(x),
                    None => target_shapes.push((shape, vec![x])),
                }
            }
            let mut reference_shapes: HashMap<Shape, Vec<MethodId>> = HashMap::new();
            for &y in &a.owner_methods[reference_owner] {
                if a.methods[y].seq.is_empty() || reverse_methods.contains_key(&y) {
                    continue;
                }
                reference_shapes.entry(a.methods[y].shape()).or_default().push(y);
            }
            for (shape, xs) in target_shapes {
                if let ([x], Some([y])) = (xs.as_slice(), reference_shapes.get(&shape).map(Vec::as_slice)) {
                    link(*x, *y, "shape", &mut method_map, &mut reverse_methods);
                }
            }
        }

        let mut votes = Votes::default();

        type CallbackKey<'k> = (&'k str, Vec<(Side, u32, Option<Key>)>);
        let callback_key = |graph: &Graph, table: &'a Table<'a>, map: &dyn Fn(&Key) -> Option<Key>, owner: OwnerId, key: &Key, callback: &str| -> Option<CallbackKey<'a>> {
            let method = graph.method(owner, callback)?;
            let mut messages: Vec<(Side, u32, Option<Key>)> =
                graph.methods[method].seq.iter().map(|site| (site.key.0, site.argc, map(&site.key))).collect();
            messages.sort_unstable();
            Some((table.tokens(key), messages))
        };
        let target_map = |key: &Key| pairs.get(key);
        let reference_map = |key: &Key| inverse.contains_key(key).then_some(*key);
        for &(target_owner, reference_owner) in &owner_map {
            let mut target_keys: Vec<(CallbackKey<'a>, Vec<(Key, MethodId)>)> = Vec::new();
            for &method in &t.owner_methods[target_owner] {
                for site in &t.methods[method].seq {
                    if site.key.0 != Side::In || pairs.contains(&site.key) {
                        continue;
                    }
                    let Some(callback) = site.args.last() else { continue };
                    let Some(key) = callback_key(t, self.target, &target_map, target_owner, &site.key, callback) else {
                        continue;
                    };
                    let Some(callback_method) = t.method(target_owner, callback) else { continue };
                    match target_keys.iter_mut().find(|(known, _)| *known == key) {
                        Some((_, list)) => list.push((site.key, callback_method)),
                        None => target_keys.push((key, vec![(site.key, callback_method)])),
                    }
                }
            }
            let mut reference_keys: HashMap<CallbackKey<'a>, Vec<(Key, MethodId)>> = HashMap::new();
            for &method in &a.owner_methods[reference_owner] {
                for site in &a.methods[method].seq {
                    if site.key.0 != Side::In || inverse.contains_key(&site.key) {
                        continue;
                    }
                    let Some(callback) = site.args.last() else { continue };
                    let Some(key) = callback_key(a, self.reference, &reference_map, reference_owner, &site.key, callback)
                    else {
                        continue;
                    };
                    let Some(callback_method) = a.method(reference_owner, callback) else { continue };
                    reference_keys.entry(key).or_default().push((site.key, callback_method));
                }
            }
            for (key, xs) in target_keys {
                let ys = reference_keys.get(&key).map_or(&[][..], Vec::as_slice);
                let distinct_x: HashSet<Key> = xs.iter().map(|(k, _)| *k).collect();
                let distinct_y: HashSet<Key> = ys.iter().map(|(k, _)| *k).collect();
                if distinct_x.len() == 1 && distinct_y.len() == 1 && !key.1.is_empty() {
                    votes.add(xs[0].0, ys[0].0, "rr".to_owned());
                    let (x, y) = (xs[0].1, ys[0].1);
                    if !method_map.contains_key(&x) && !reverse_methods.contains_key(&y) {
                        link(x, y, "rr", &mut method_map, &mut reverse_methods);
                    }
                }
            }
        }

        let mut target_site_order: Vec<Key> = Vec::new();
        let mut target_site_methods: HashMap<Key, BTreeSet<(MethodId, u32)>> = HashMap::new();
        for (method, info) in t.methods.iter().enumerate() {
            for site in &info.seq {
                if pairs.contains(&site.key) {
                    continue;
                }
                let entry = target_site_methods.entry(site.key).or_default();
                if entry.is_empty() {
                    target_site_order.push(site.key);
                }
                entry.insert((method, site.argc));
            }
        }
        let mut reference_site_methods: HashMap<Key, BTreeSet<(MethodId, u32)>> = HashMap::new();
        for (method, info) in a.methods.iter().enumerate() {
            for site in &info.seq {
                if !inverse.contains_key(&site.key) {
                    reference_site_methods.entry(site.key).or_default().insert((method, site.argc));
                }
            }
        }
        let candidates = |sites: &BTreeSet<(MethodId, u32)>,
                          own: Side,
                          own_graph: &Graph,
                          mapping: &HashMap<MethodId, MethodId>,
                          owner_mapping: &HashMap<OwnerId, OwnerId>,
                          other: &Graph,
                          used: &dyn Fn(&Key) -> bool|
         -> (Option<HashSet<Key>>, usize) {
            let mut result: Option<HashSet<Key>> = None;
            let mut level = 0;
            for &(method, argc) in sites {
                let pool: Vec<&Site> = if let Some(&target) = mapping.get(&method) {
                    level += 1;
                    other.methods[target].seq.iter().collect()
                } else if let Some(&owner) = owner_mapping.get(&own_graph.methods[method].owner) {
                    other.owner_methods[owner].iter().flat_map(|&m| other.methods[m].seq.iter()).collect()
                } else {
                    continue;
                };
                let found: HashSet<Key> = pool
                    .into_iter()
                    .filter(|site| !used(&site.key) && site.argc == argc && site.key.0 == own)
                    .map(|site| site.key)
                    .collect();
                result = Some(match result {
                    None => found,
                    Some(previous) => previous.intersection(&found).copied().collect(),
                });
            }
            (result, level)
        };
        for x in &target_site_order {
            let Some(sites) = target_site_methods.get(x) else { continue };
            if sites.len() < 2 {
                continue;
            }
            let (found, level) =
                candidates(sites, x.0, t, &method_map, &owner_lookup, a, &|key: &Key| inverse.contains_key(key));
            let mut found = found.unwrap_or_default();
            if x.0 == Side::In {
                found.retain(|y| self.tokens_equal(x, y));
            }
            if found.len() != 1 || level < 1 {
                continue;
            }
            let Some(&y) = found.iter().next() else { continue };
            let back_sites = reference_site_methods.get(&y).cloned().unwrap_or_default();
            let (back, _) =
                candidates(&back_sites, y.0, a, &reverse_methods, &reverse_owner, t, &|key: &Key| pairs.contains(key));
            let Some(mut back) = back else { continue };
            if y.0 == Side::In {
                back.retain(|z| self.tokens_equal(z, &y));
            }
            if back.len() == 1 && back.contains(x) {
                votes.add(*x, y, "sites".to_owned());
            }
        }

        for &x in &method_order {
            let Some(&y) = method_map.get(&x) else { continue };
            let prov = provenance.get(&x).copied().unwrap_or("sig");
            let target_seq = &t.methods[x].seq;
            let reference_seq = &a.methods[y].seq;
            let target_unique = dedupe(target_seq);
            let reference_unique = dedupe(reference_seq);
            if let ([left], [right]) = (target_unique.as_slice(), reference_unique.as_slice()) {
                if !pairs.contains(&left.key)
                    && !inverse.contains_key(&right.key)
                    && left.key.0 == right.key.0
                    && left.argc == right.argc
                {
                    votes.add(left.key, right.key, format!("single:{prov}"));
                }
                continue;
            }
            let mut target_groups: Vec<(GroupKey<'_>, BTreeSet<Key>)> = Vec::new();
            for site in target_seq {
                if pairs.contains(&site.key) {
                    continue;
                }
                let group = self.group_key(site, self.target);
                match target_groups.iter_mut().find(|(known, _)| *known == group) {
                    Some((_, set)) => {
                        set.insert(site.key);
                    }
                    None => target_groups.push((group, BTreeSet::from([site.key]))),
                }
            }
            let mut reference_groups: HashMap<GroupKey<'_>, BTreeSet<Key>> = HashMap::new();
            for site in reference_seq {
                if !inverse.contains_key(&site.key) {
                    reference_groups.entry(self.group_key(site, self.reference)).or_default().insert(site.key);
                }
            }
            for (group, xs) in &target_groups {
                if let (Some(&left), Some(ys)) = (xs.first(), reference_groups.get(group))
                    && xs.len() == 1
                    && ys.len() == 1
                    && let Some(&right) = ys.first()
                {
                    votes.add(left, right, format!("group:{prov}"));
                }
            }
            for (left, right, kind) in align(target_seq, reference_seq, pairs, &inverse) {
                votes.add(left, right, format!("{kind}:{prov}"));
            }
        }

        for &(target_owner, reference_owner) in &owner_map {
            let mut free_target: [BTreeSet<Key>; 2] = Default::default();
            let mut free_reference: [BTreeSet<Key>; 2] = Default::default();
            let slot = |side: Side| usize::from(side == Side::Out);
            for &method in &t.owner_methods[target_owner] {
                for site in &t.methods[method].seq {
                    if !pairs.contains(&site.key)
                        && t.locations.get(&site.key).is_some_and(|owners| owners.len() == 1 && owners.contains(&target_owner))
                    {
                        free_target[slot(site.key.0)].insert(site.key);
                    }
                }
            }
            for &method in &a.owner_methods[reference_owner] {
                for site in &a.methods[method].seq {
                    if !inverse.contains_key(&site.key)
                        && a.locations.get(&site.key).is_some_and(|owners| owners.len() == 1 && owners.contains(&reference_owner))
                    {
                        free_reference[slot(site.key.0)].insert(site.key);
                    }
                }
            }
            for index in 0..2 {
                if free_target[index].len() == 1
                    && free_reference[index].len() == 1
                    && let (Some(&x), Some(&y)) = (free_target[index].first(), free_reference[index].first())
                {
                    votes.add(x, y, "owner1".to_owned());
                }
            }
        }

        let mut reverse: HashMap<Key, HashSet<Key>> = HashMap::new();
        for (target_key, counts) in &votes.counts {
            for (reference_key, _) in counts {
                reverse.entry(*reference_key).or_default().insert(*target_key);
            }
        }
        let mut accepted = Vec::new();
        for target_key in &votes.order {
            let Some(counts) = votes.counts.get(target_key) else { continue };
            if counts.len() != 1 || pairs.contains(target_key) {
                continue;
            }
            let reference_key = counts[0].0;
            if reverse.get(&reference_key).map_or(0, HashSet::len) != 1 || inverse.contains_key(&reference_key) {
                continue;
            }
            let Some(labels) = votes.labels.get(&(*target_key, reference_key)) else { continue };
            let Some(mut label) = labels
                .iter()
                .min_by(|left, right| {
                    rule_rank(left).cmp(&rule_rank(right)).then_with(|| {
                        let left_value = confidence(target_key.0, &format!("ctx_{left}"));
                        let right_value = confidence(target_key.0, &format!("ctx_{right}"));
                        left_value.total_cmp(&right_value)
                    })
                })
                .cloned()
            else {
                continue;
            };
            if !self.compat(target_key, &reference_key) {
                let drift = target_key.0 == Side::In
                    && (label.starts_with("seq1") || label.starts_with("seqn"))
                    && drift_compatible(self.reference.tokens(&reference_key), self.target.tokens(target_key));
                if !drift {
                    continue;
                }
                label = "drift".to_owned();
            }
            if labels.len() > 1 {
                label.push('+');
            }
            accepted.push((*target_key, Accepted { reference: reference_key, label: format!("ctx_{label}") }));
        }
        accepted
    }
}

fn align(target: &[Site], reference: &[Site], pairs: &Pairs, inverse: &HashMap<Key, Key>) -> Vec<(Key, Key, &'static str)> {
    let anchors = lcs_pairs(target, reference, |x, y| pairs.get(&x.key) == Some(y.key));
    let present: HashSet<Key> = reference.iter().map(|site| site.key).collect();
    let common: HashSet<Key> =
        target.iter().filter_map(|site| pairs.get(&site.key)).filter(|key| present.contains(key)).collect();
    let anchored: HashSet<Key> = anchors.iter().map(|&(_, j)| reference[j].key).collect();
    if anchors.len() < 2 || anchored != common {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut bounds: Vec<(isize, isize)> = vec![(-1, -1)];
    bounds.extend(anchors.iter().map(|&(i, j)| (i as isize, j as isize)));
    bounds.push((target.len() as isize, reference.len() as isize));
    for window in bounds.windows(2) {
        let gap_target = &target[(window[0].0 + 1) as usize..window[1].0 as usize];
        let gap_reference = &reference[(window[0].1 + 1) as usize..window[1].1 as usize];
        if gap_target.is_empty() || gap_reference.is_empty() {
            continue;
        }
        if gap_target.iter().any(|site| pairs.contains(&site.key)) || gap_reference.iter().any(|site| inverse.contains_key(&site.key)) {
            continue;
        }
        let gap_target = dedupe(gap_target);
        let gap_reference = dedupe(gap_reference);
        if gap_target.len() != gap_reference.len() {
            continue;
        }
        if !gap_target.iter().zip(&gap_reference).all(|(x, y)| x.key.0 == y.key.0 && x.argc == y.argc) {
            continue;
        }
        let distinct: HashSet<(Side, u32)> = gap_target.iter().map(|site| (site.key.0, site.argc)).collect();
        if distinct.len() != gap_target.len() {
            continue;
        }
        let kind = if gap_target.len() == 1 { "seq1" } else { "seqn" };
        out.extend(gap_target.iter().zip(&gap_reference).map(|(x, y)| (x.key, y.key, kind)));
    }
    out
}
