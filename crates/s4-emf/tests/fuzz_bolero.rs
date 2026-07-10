//! Bolero fuzz targets — coverage-guided fuzzing for the s4-emf surface that
//! eats untrusted input: the EMF parser, the DoS-guard estimators
//! (`samples_bounded` / `samples_bounded_bytes`), and the builder → parse
//! round-trip contract.
//!
//! ## Why bolero
//!
//! The same `check!` API dispatches to multiple fuzz engines. Under plain
//! `cargo test` it uses the random engine (CI smoke); under
//! `cargo bolero test --engine libfuzzer` it becomes **coverage-guided**
//! (nightly fuzz workflow, requires nightly Rust + cargo-bolero).
//!
//! ## Running
//!
//! ```bash
//! # 1. CI / dev smoke (random engine, plain cargo test)
//! cargo test -p s4-emf --test fuzz_bolero
//!
//! # 2. Coverage-guided fuzz (nightly Rust)
//! cargo install cargo-bolero
//! cd crates/s4-emf
//! cargo bolero test --engine libfuzzer --profile fuzz emf_parse_bolero -- \
//!     -max_total_time=1800
//!
//! # 3. Replay a crash artifact
//! cargo bolero test --engine libfuzzer --profile fuzz <target> -- <crash-file>
//! ```
//!
//! Corpus accumulates under `crates/s4-emf/tests/__fuzz__/<target>/corpus/`.

#![allow(clippy::unwrap_used)] // test code

use std::collections::HashSet;

use s4_emf::{EmfBuilder, EmfSample, MetricDefinition, MetricDirective, parse};
use serde_json::{Map, Value};

/// Structured EMF generator input:
/// `(timestamp, directives, members)` where a directive is
/// `(namespace, dimension_sets, metrics = [(name, unit)])` and a member is
/// `(name, shape selector, numbers, string)`.
type StructuredEmf = (
    i64,
    Vec<(String, Vec<Vec<String>>, Vec<(String, Option<String>)>)>,
    Vec<(String, u8, Vec<f64>, String)>,
);

/// Soundness-invariant caps shared by the structured targets.
const MS: usize = 4096;
const MV: usize = 65536;
const MB: usize = 1 << 20;

/// Metadata string content bytes `samples()` actually cloned for one sample —
/// the ground truth the `samples_bounded_bytes` estimate must never
/// under-count.
fn cloned_metadata_bytes(s: &EmfSample) -> usize {
    s.namespace.len()
        + s.metric_name.len()
        + s.unit.as_deref().map_or(0, str::len)
        + s.dimensions
            .iter()
            .map(|(k, v)| k.len() + v.len())
            .sum::<usize>()
}

/// Total f64 elements `samples()` actually materialized (values + counts).
fn materialized_values(samples: &[EmfSample]) -> usize {
    samples
        .iter()
        .map(|s| s.values.len() + s.counts.as_ref().map_or(0, Vec::len))
        .sum()
}

/// Assemble a JSON EMF document from the structured input. Member shapes
/// (`shape % 5`): 0 = scalar number (first finite, or skip the member),
/// 1 = array of finite numbers, 2 = histogram object (same filtered array as
/// both `Values` and `Counts`), 3 = string, 4 = null.
/// `serde_json::Number::from_f64` filters non-finite floats.
fn assemble_emf_json(input: &StructuredEmf) -> Vec<u8> {
    let (ts, directives, members) = input;

    let cw: Vec<Value> = directives
        .iter()
        .map(|(namespace, sets, metrics)| {
            let metrics_json: Vec<Value> = metrics
                .iter()
                .map(|(name, unit)| {
                    let mut m = Map::new();
                    m.insert("Name".into(), Value::String(name.clone()));
                    if let Some(unit) = unit {
                        m.insert("Unit".into(), Value::String(unit.clone()));
                    }
                    Value::Object(m)
                })
                .collect();
            serde_json::json!({
                "Namespace": namespace,
                "Dimensions": sets,
                "Metrics": metrics_json,
            })
        })
        .collect();

    let mut root = Map::new();
    root.insert(
        "_aws".into(),
        serde_json::json!({ "Timestamp": ts, "CloudWatchMetrics": cw }),
    );
    // A generated member named `_aws` overwrites the block above — that is a
    // legitimate hostile input; parse() must reject it with a typed error.
    for (name, shape, nums, string) in members {
        let finite: Vec<Value> = nums
            .iter()
            .filter_map(|v| serde_json::Number::from_f64(*v).map(Value::Number))
            .collect();
        let value = match shape % 5 {
            0 => match finite.first() {
                Some(v) => v.clone(),
                None => continue,
            },
            1 => Value::Array(finite),
            2 => {
                let mut obj = Map::new();
                obj.insert("Values".into(), Value::Array(finite.clone()));
                obj.insert("Counts".into(), Value::Array(finite));
                Value::Object(obj)
            }
            3 => Value::String(string.clone()),
            _ => Value::Null,
        };
        root.insert(name.clone(), value);
    }
    serde_json::to_vec(&Value::Object(root)).unwrap()
}

/// `parse` eats attacker-controlled bytes (EMF bodies arrive over the wire):
/// arbitrary input must yield a typed `EmfError`, never a panic.
#[test]
fn emf_parse_bolero() {
    bolero::check!()
        .with_type::<Vec<u8>>()
        .for_each(|input: &Vec<u8>| {
            let _ = parse(input);
        });
}

/// Structured documents through `parse`, then the DoS-guard soundness
/// invariants: whenever `samples_bounded` / `samples_bounded_bytes` say Ok,
/// what `samples()` actually materialized must be within the caps — i.e. the
/// pre-materialization estimates are never under-estimates.
#[test]
fn emf_parse_structured_bolero() {
    bolero::check!()
        .with_type::<StructuredEmf>()
        .for_each(|input: &StructuredEmf| {
            let bytes = assemble_emf_json(input);
            let Ok(doc) = parse(&bytes) else {
                return; // typed rejection is fine
            };

            if let Ok(samples) = doc.samples_bounded(MS, MV) {
                assert!(samples.len() <= MS, "sample estimate under-counted");
                assert!(
                    materialized_values(&samples) <= MV,
                    "value estimate under-counted"
                );
            }

            if let Ok(samples) = doc.samples_bounded_bytes(MS, MV, MB) {
                assert!(samples.len() <= MS, "sample estimate under-counted");
                assert!(
                    materialized_values(&samples) <= MV,
                    "value estimate under-counted"
                );
                let meta: usize = samples.iter().map(cloned_metadata_bytes).sum();
                assert!(meta <= MB, "metadata byte estimate under-counted: {meta}");
            }
        });
}

/// The same structured input driven through `EmfBuilder`: whenever `build()`
/// accepts (`to_vec()` Ok), the output MUST parse back — that is `build()`'s
/// round-trip contract — with the same timestamp, identical directives, and
/// every pushed member present. Typed `to_vec()` errors (unset/reserved
/// members, shape conflicts, non-finite values) are fine.
#[test]
fn emf_builder_parse_roundtrip_bolero() {
    bolero::check!()
        .with_type::<StructuredEmf>()
        .for_each(|input: &StructuredEmf| {
            let (ts, directives, members) = input;
            let mut builder = EmfBuilder::new(*ts);
            let mut pushed: HashSet<&str> = HashSet::new();

            let mut expected_directives = Vec::new();
            for (namespace, sets, metrics) in directives {
                let directive = MetricDirective {
                    namespace: namespace.clone(),
                    dimension_sets: sets.clone(),
                    metrics: metrics
                        .iter()
                        .map(|(name, unit)| MetricDefinition {
                            name: name.clone(),
                            unit: unit.clone(),
                            storage_resolution: None,
                        })
                        .collect(),
                };
                expected_directives.push(directive.clone());
                builder = builder.metric_directive(directive);
            }

            // Member shapes (`shape % 4`): scalar / plain array / histogram
            // (same-length counts) / string metadata. A member literally
            // named `_aws` is skipped — build() rejects it by design and
            // that path is covered by a unit test.
            for (name, shape, nums, string) in members {
                if name == "_aws" {
                    continue;
                }
                builder = match shape % 4 {
                    0 => builder.metric_value(name.clone(), nums.first().copied().unwrap_or(0.0)),
                    1 => builder.metric_values(name.clone(), nums.clone(), None),
                    2 => builder.metric_values(name.clone(), nums.clone(), Some(nums.clone())),
                    _ => builder.metadata(name.clone(), Value::String(string.clone())),
                };
                pushed.insert(name.as_str());
            }

            // Satisfy the directives' references so the Ok path is actually
            // exercised (random names rarely collide with random members).
            // Collisions with already-pushed members of the wrong shape are
            // kept — they drive build()'s typed rejection paths.
            for (_, sets, metrics) in directives {
                for key in sets.iter().flatten() {
                    if key != "_aws" && pushed.insert(key.as_str()) {
                        builder = builder.dimension(key.clone(), "v");
                    }
                }
                for (name, _) in metrics {
                    if name != "_aws" && pushed.insert(name.as_str()) {
                        builder = builder.metric_value(name.clone(), 1.0);
                    }
                }
            }

            match builder.to_vec() {
                Ok(bytes) => {
                    let doc = parse(&bytes).expect("build() Ok output must parse back");
                    assert_eq!(doc.timestamp, *ts, "timestamp must round-trip");
                    assert_eq!(
                        doc.directives, expected_directives,
                        "directives must round-trip"
                    );
                    for name in &pushed {
                        assert!(
                            doc.members.contains_key(*name),
                            "member `{name}` lost in round-trip"
                        );
                    }
                }
                Err(_typed) => {} // typed rejection is fine
            }
        });
}
