//! s4-emf — CloudWatch Embedded Metric Format (EMF) parser and serializer.
//!
//! Net-new shared crate. Parses CloudWatch Embedded Metric Format documents
//! (the `_aws` directive block + metric/dimension fields) into a flat metric
//! stream a cardinality/aggregation pipeline can consume, and serializes
//! aggregated metrics back to EMF for the CloudWatch-Logs extraction path.
//!
//! # Overview
//!
//! An EMF document is a single JSON object with a reserved `_aws` member plus
//! arbitrary top-level members that hold metric values and dimension values:
//!
//! ```json
//! {
//!   "_aws": {
//!     "Timestamp": 1574109732004,
//!     "CloudWatchMetrics": [
//!       {
//!         "Namespace": "MyApp",
//!         "Dimensions": [ ["functionVersion"], ["functionVersion", "service"] ],
//!         "Metrics": [ { "Name": "latency", "Unit": "Milliseconds", "StorageResolution": 60 } ]
//!       }
//!     ]
//!   },
//!   "functionVersion": "$LATEST",
//!   "service": "checkout",
//!   "latency": 100,
//!   "requestId": "989ffbf8-9ace-4817-a57c-e4dd734019ee"
//! }
//! ```
//!
//! [`parse`] validates the document strictly and returns an [`EmfDocument`].
//! [`EmfDocument::samples`] flattens it into one [`EmfSample`] per
//! (directive × metric × dimension-set) — exactly what an aggregation pipeline
//! consumes. [`EmfBuilder`] is the inverse: a fluent emit path that round-trips
//! back through [`parse`].
//!
//! # Untrusted input
//!
//! [`EmfDocument::samples`] eagerly materializes the *entire* flattened vector,
//! cloning each metric's value/count arrays once per dimension set. A small but
//! adversarial document (a long value array declared across many repeated
//! dimension sets, or a scalar metric fanned out over thousands of dimension
//! sets) can amplify into hundreds of GiB of allocation before any caller-side
//! guard runs. **Do not call [`EmfDocument::samples`] on untrusted or unbounded
//! input.** Use [`EmfDocument::samples_bounded_bytes`] instead: it computes a
//! pre-estimate of the flattened sample count, f64 element count, AND cloned
//! metadata string bytes, and returns [`EmfError::ExpansionTooLarge`] /
//! [`EmfError::MetadataTooLarge`] *before* allocating if any bound is
//! exceeded. [`EmfDocument::samples_bounded`] is the cheaper length-only
//! variant for input whose string sizes are already bounded elsewhere.

use serde_json::{Map, Value};

/// Reserved top-level member that carries the EMF metadata block.
const AWS_KEY: &str = "_aws";

/// Errors produced while parsing or building an EMF document.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EmfError {
    /// The input was not valid JSON, or a value had an unexpected JSON type
    /// that `serde` reports while deserializing the `_aws` block.
    #[error("invalid EMF JSON: {0}")]
    Json(#[from] serde_json::Error),

    /// The document's top level was not a JSON object.
    #[error("EMF document root must be a JSON object")]
    NotAnObject,

    /// The reserved `_aws` member is missing.
    #[error("EMF document is missing the reserved `_aws` block")]
    MissingAwsBlock,

    /// A directive referenced a metric or dimension name that has no matching
    /// top-level member in the document.
    ///
    /// `kind` is `"metric"` or `"dimension"`.
    #[error("EMF directive references {kind} `{name}` which is not a top-level member")]
    MissingMember {
        /// `"metric"` or `"dimension"`.
        kind: &'static str,
        /// The referenced member name.
        name: String,
    },

    /// A metric member existed but its value could not be interpreted as a
    /// scalar number or an array of numbers.
    #[error("metric `{name}` has a value that is not a number or array of numbers")]
    BadMetricValue {
        /// The offending metric name.
        name: String,
    },

    /// A dimension member existed but its value was not a string.
    #[error("dimension `{name}` has a value that is not a string")]
    BadDimensionValue {
        /// The offending dimension name.
        name: String,
    },

    /// The `Counts` array supplied for an array-valued metric did not match the
    /// length of the `Values` array.
    #[error("metric `{name}` has a `Counts` array of length {counts} but {values} values")]
    CountsLengthMismatch {
        /// The metric name.
        name: String,
        /// Number of values.
        values: usize,
        /// Number of counts.
        counts: usize,
    },

    /// The builder was asked to emit a document that references a member that
    /// was never supplied via `.dimension`/`.metric_value`/`.metric_values`.
    #[error("builder directive references {kind} `{name}` which was never set")]
    UnsetMember {
        /// `"metric"` or `"dimension"`.
        kind: &'static str,
        /// The referenced member name.
        name: String,
    },

    /// [`EmfDocument::samples_bounded`] estimated that flattening would exceed a
    /// caller-supplied bound, so it refused to materialize the sample vector.
    ///
    /// Both counts are length-only pre-estimates computed from the directives
    /// and member shapes with saturating arithmetic (so a pathological document
    /// can never overflow these fields into a small value). At least one of
    /// `samples > max_samples` or `values > max_values` holds.
    #[error(
        "EMF expansion too large: {samples} samples (max {max_samples}), \
         {values} values (max {max_values})"
    )]
    ExpansionTooLarge {
        /// Estimated total flattened sample count
        /// (Σ directive `metrics.len() × dimension_sets.len()`), saturating.
        samples: usize,
        /// Estimated total `f64` element count cloned across every sample's
        /// `values` AND `counts` arrays
        /// (Σ directive Σ metric `member-numeric-len × dimension_sets.len()`,
        /// where histogram members contribute `Values.len() + Counts.len()`),
        /// saturating.
        values: usize,
        /// The caller-supplied sample-count cap.
        max_samples: usize,
        /// The caller-supplied value-element cap.
        max_values: usize,
    },

    /// [`EmfDocument::samples_bounded_bytes`] estimated that flattening would
    /// clone more metadata string content than the caller-supplied byte cap,
    /// so it refused to materialize the sample vector.
    ///
    /// `metadata_bytes` is a pre-estimate (saturating arithmetic) of the total
    /// string content bytes [`EmfDocument::samples`] would clone across every
    /// sample: namespace + metric name + unit + each resolved dimension
    /// (key, value) pair. Vec/String container overhead is not included —
    /// this bounds content bytes, not allocator-level footprint.
    #[error(
        "EMF metadata expansion too large: {metadata_bytes} bytes of cloned \
         strings (max {max_metadata_bytes})"
    )]
    MetadataTooLarge {
        /// Estimated total metadata string content bytes `samples()` would
        /// clone, saturating.
        metadata_bytes: usize,
        /// The caller-supplied metadata byte cap.
        max_metadata_bytes: usize,
    },

    /// A builder metric member was given a non-finite (`NaN` / `±Inf`) value.
    ///
    /// JSON has no representation for non-finite numbers, so there is nothing
    /// faithful [`EmfBuilder::build`] could emit; silently rewriting the value
    /// (e.g. to `0`) would misreport the metric. `name` is the first offending
    /// metric member recorded by the builder.
    #[error("metric `{name}` was given a non-finite (NaN/Inf) value, which JSON cannot represent")]
    NonFiniteMetricValue {
        /// The first metric member that received a non-finite value.
        name: String,
    },

    /// The builder's member map contains the reserved key `_aws`.
    ///
    /// The `_aws` member is where [`EmfBuilder::build`] writes the metadata
    /// block; a caller-supplied member of that name would be silently
    /// overwritten (and could never round-trip through [`parse`], which
    /// strips `_aws` before exposing [`EmfDocument::members`]).
    #[error("EMF member name `_aws` is reserved for the metadata block")]
    ReservedMemberName,
}

/// A single metric definition inside a directive's `Metrics` array.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MetricDefinition {
    /// Metric name; must resolve to a top-level member.
    #[serde(rename = "Name")]
    pub name: String,
    /// Optional CloudWatch unit (e.g. `"Milliseconds"`).
    #[serde(rename = "Unit", default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Optional storage resolution in seconds (1 for high-resolution, else 60).
    #[serde(
        rename = "StorageResolution",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub storage_resolution: Option<u32>,
}

/// One `CloudWatchMetrics` directive: a namespace, the dimension sets it
/// publishes across, and the metrics it declares.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MetricDirective {
    /// CloudWatch namespace.
    #[serde(rename = "Namespace")]
    pub namespace: String,
    /// Each inner `Vec<String>` is one ordered dimension set (a list of
    /// dimension-key names).
    #[serde(rename = "Dimensions")]
    pub dimension_sets: Vec<Vec<String>>,
    /// Metric definitions declared by this directive.
    #[serde(rename = "Metrics")]
    pub metrics: Vec<MetricDefinition>,
}

/// The `_aws` metadata block, used internally for (de)serialization.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct AwsBlock {
    #[serde(rename = "Timestamp")]
    timestamp: i64,
    #[serde(rename = "CloudWatchMetrics")]
    cloud_watch_metrics: Vec<MetricDirective>,
}

/// A fully parsed and validated EMF document.
///
/// Holds the metadata directives plus the complete top-level member map (with
/// the `_aws` block removed), so non-metric metadata (e.g. `requestId`) is
/// preserved and round-trips through the builder.
#[derive(Debug, Clone)]
pub struct EmfDocument {
    /// Epoch milliseconds from `_aws.Timestamp`.
    pub timestamp: i64,
    /// The `CloudWatchMetrics` directives.
    pub directives: Vec<MetricDirective>,
    /// All top-level members except `_aws` — both referenced metric/dimension
    /// values and unreferenced metadata.
    pub members: Map<String, Value>,
}

/// One flattened metric observation: a single metric, under a single dimension
/// set, at one timestamp.
///
/// A scalar metric value becomes `values: vec![v], counts: None`. An
/// array-valued metric carries its `values` (and optional parallel `counts`)
/// directly. This is exactly what a cardinality/aggregation pipeline consumes.
#[derive(Debug, Clone, PartialEq)]
pub struct EmfSample {
    /// CloudWatch namespace.
    pub namespace: String,
    /// Metric name.
    pub metric_name: String,
    /// Optional CloudWatch unit.
    pub unit: Option<String>,
    /// Optional storage resolution (seconds).
    pub storage_resolution: Option<u32>,
    /// Resolved (key, value) dimension pairs for this sample's dimension set,
    /// in the directive's declared order.
    pub dimensions: Vec<(String, String)>,
    /// The metric value(s). Always non-empty for a scalar (length 1).
    pub values: Vec<f64>,
    /// Optional parallel `Counts` for histogram-form (values + counts) metrics.
    pub counts: Option<Vec<f64>>,
    /// Epoch milliseconds.
    pub timestamp: i64,
}

/// Parse and strictly validate an EMF document from raw bytes.
///
/// # Errors
///
/// Returns [`EmfError`] on malformed JSON, a non-object root, a missing `_aws`
/// block, a directive that references a metric/dimension name with no matching
/// top-level member, or a referenced member whose value has the wrong shape.
pub fn parse(bytes: &[u8]) -> Result<EmfDocument, EmfError> {
    let root: Value = serde_json::from_slice(bytes)?;
    let Value::Object(mut map) = root else {
        return Err(EmfError::NotAnObject);
    };

    let aws_value = map.remove(AWS_KEY).ok_or(EmfError::MissingAwsBlock)?;
    let aws: AwsBlock = serde_json::from_value(aws_value)?;

    // Validate that every metric and dimension referenced by every directive
    // resolves to a top-level member, and that its value has a usable shape.
    //
    // Memoization: the same metric or dimension member is often referenced
    // from many directives / dimension sets (especially after the EMF
    // CardinalityExploder-style cross product). Validation is type-only and
    // would re-walk the underlying array on every reference, so an
    // adversarial document with a large `Values` array referenced N times
    // could turn parse time into `array_len × N`. We dedupe by top-level
    // member name (which is what is looked up in `map`).
    let mut validated_metrics: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut validated_dimensions: std::collections::HashSet<&str> =
        std::collections::HashSet::new();
    for directive in &aws.cloud_watch_metrics {
        for metric in &directive.metrics {
            if !validated_metrics.insert(metric.name.as_str()) {
                continue;
            }
            let value = map
                .get(&metric.name)
                .ok_or_else(|| EmfError::MissingMember {
                    kind: "metric",
                    name: metric.name.clone(),
                })?;
            // Validate shape eagerly so `parse` is strict, not lazy. Use the
            // non-allocating validator: a full `metric_values(...)` here
            // would build the `Vec<f64>` (and `Counts` Vec for histograms)
            // just to throw it away, which lets a large `Values` array drive
            // CPU + allocation during parse before any `samples_bounded` cap
            // applies. `validate_metric_value` only checks types/length, so
            // it's O(n) but does not allocate.
            validate_metric_value(&metric.name, value)?;
        }
        for set in &directive.dimension_sets {
            for key in set {
                if !validated_dimensions.insert(key.as_str()) {
                    continue;
                }
                let value = map.get(key).ok_or_else(|| EmfError::MissingMember {
                    kind: "dimension",
                    name: key.clone(),
                })?;
                validate_dimension_value(key, value)?;
            }
        }
    }

    Ok(EmfDocument {
        timestamp: aws.timestamp,
        directives: aws.cloud_watch_metrics,
        members: map,
    })
}

/// Extract the numeric value(s) for a metric member.
///
/// Accepts a scalar number (→ single-element vec) or an array of numbers.
/// Also accepts the histogram object form `{ "Values": [...], "Counts": [...] }`.
fn metric_values(name: &str, value: &Value) -> Result<(Vec<f64>, Option<Vec<f64>>), EmfError> {
    match value {
        Value::Number(n) => {
            let v = n.as_f64().ok_or_else(|| EmfError::BadMetricValue {
                name: name.to_string(),
            })?;
            Ok((vec![v], None))
        }
        Value::Array(items) => {
            let values = number_array(name, items)?;
            Ok((values, None))
        }
        // Histogram object form: { "Values": [...], "Counts": [...] }.
        Value::Object(obj) => {
            let values_val = obj.get("Values").ok_or_else(|| EmfError::BadMetricValue {
                name: name.to_string(),
            })?;
            let Value::Array(value_items) = values_val else {
                return Err(EmfError::BadMetricValue {
                    name: name.to_string(),
                });
            };
            let values = number_array(name, value_items)?;
            let counts = match obj.get("Counts") {
                None => None,
                Some(Value::Array(count_items)) => {
                    let counts = number_array(name, count_items)?;
                    if counts.len() != values.len() {
                        return Err(EmfError::CountsLengthMismatch {
                            name: name.to_string(),
                            values: values.len(),
                            counts: counts.len(),
                        });
                    }
                    Some(counts)
                }
                Some(_) => {
                    return Err(EmfError::BadMetricValue {
                        name: name.to_string(),
                    });
                }
            };
            Ok((values, counts))
        }
        _ => Err(EmfError::BadMetricValue {
            name: name.to_string(),
        }),
    }
}

/// Non-allocating validator used by [`parse`]: walks the same shapes
/// [`metric_values`] accepts (scalar number, array of numbers, histogram
/// object with `Values` + optional length-matched `Counts`) and returns the
/// same `EmfError` on a mismatch, **without** materializing the `Vec<f64>`.
///
/// `parse` calls this once per metric reference; `metric_values` is then used
/// only by [`EmfDocument::samples`] when it actually builds the flat sample
/// vector. This split is what makes a multi-MB `Values` array safe at parse
/// time — the parser would otherwise allocate (and a repeated-reference
/// document would re-allocate) the full `Vec<f64>` before the caller's
/// `samples_bounded` cap had a chance to run.
fn validate_metric_value(name: &str, value: &Value) -> Result<(), EmfError> {
    match value {
        Value::Number(n) => {
            // A JSON number that isn't representable as f64 (extreme arbitrary
            // precision) is rejected the same way `metric_values` does.
            if n.as_f64().is_none() {
                return Err(EmfError::BadMetricValue {
                    name: name.to_string(),
                });
            }
            Ok(())
        }
        Value::Array(items) => validate_number_array(name, items),
        Value::Object(obj) => {
            let values_val = obj.get("Values").ok_or_else(|| EmfError::BadMetricValue {
                name: name.to_string(),
            })?;
            let Value::Array(value_items) = values_val else {
                return Err(EmfError::BadMetricValue {
                    name: name.to_string(),
                });
            };
            validate_number_array(name, value_items)?;
            match obj.get("Counts") {
                None => {}
                Some(Value::Array(count_items)) => {
                    validate_number_array(name, count_items)?;
                    if count_items.len() != value_items.len() {
                        return Err(EmfError::CountsLengthMismatch {
                            name: name.to_string(),
                            values: value_items.len(),
                            counts: count_items.len(),
                        });
                    }
                }
                Some(_) => {
                    return Err(EmfError::BadMetricValue {
                        name: name.to_string(),
                    });
                }
            }
            Ok(())
        }
        _ => Err(EmfError::BadMetricValue {
            name: name.to_string(),
        }),
    }
}

/// Non-allocating array validator: every element must be representable as
/// f64. Returns on the first non-number element.
fn validate_number_array(name: &str, items: &[Value]) -> Result<(), EmfError> {
    for item in items {
        if item.as_f64().is_none() {
            return Err(EmfError::BadMetricValue {
                name: name.to_string(),
            });
        }
    }
    Ok(())
}

/// Convert a JSON array into a `Vec<f64>`, erroring on any non-number element.
fn number_array(name: &str, items: &[Value]) -> Result<Vec<f64>, EmfError> {
    items
        .iter()
        .map(|item| {
            item.as_f64().ok_or_else(|| EmfError::BadMetricValue {
                name: name.to_string(),
            })
        })
        .collect()
}

/// Extract a dimension value (must be a string).
/// Non-allocating dimension validator used by [`parse`]: checks that the
/// member is a JSON string without cloning it. `samples()` clones the
/// string itself, once per emitted sample (the materialization step), so
/// the parse-time validator deliberately avoids the extra allocation that
/// a `dimension_value(...) -> Result<String, _>` shape would impose.
fn validate_dimension_value(name: &str, value: &Value) -> Result<(), EmfError> {
    if value.as_str().is_none() {
        return Err(EmfError::BadDimensionValue {
            name: name.to_string(),
        });
    }
    Ok(())
}

impl EmfDocument {
    /// Flatten the document into one [`EmfSample`] per
    /// (directive × metric × dimension-set).
    ///
    /// Members not referenced by any directive (metadata such as `requestId`)
    /// are preserved in [`EmfDocument::members`] but never appear here.
    ///
    /// A directive with no dimension sets yields no samples for that directive,
    /// mirroring CloudWatch. Callers that want the "zero dimensions" aggregate
    /// should declare an explicit empty dimension set `[]`, which yields one
    /// sample with `dimensions: []`.
    ///
    /// [`parse`] has already validated every reference, so this is infallible.
    ///
    /// # Warning: eager materialization — unsafe on untrusted input
    ///
    /// This method allocates and returns the **entire** flattened vector,
    /// cloning each metric's value/count arrays **once per dimension set**. The
    /// output size is `Σ directive (metrics.len() × dimension_sets.len())`
    /// samples, holding `Σ directive Σ metric (member-numeric-len ×
    /// dimension_sets.len())` `f64`s in total — where `member-numeric-len` is
    /// the array length for plain arrays and `Values.len() + Counts.len()` for
    /// histogram members (both arrays are cloned per dimension set). Both
    /// factors are fully attacker-controlled by the EMF body, so a small
    /// document can amplify into a multiplicative blow-up of allocation
    /// before this method returns.
    ///
    /// Call this only on input you have already bounded. For untrusted or
    /// unbounded input use [`EmfDocument::samples_bounded`], which rejects an
    /// over-large expansion via a length-only pre-estimate before allocating.
    #[must_use]
    pub fn samples(&self) -> Vec<EmfSample> {
        let mut out = Vec::new();
        for directive in &self.directives {
            // A directive with no dimension sets emits no samples — skip
            // before allocating the metric `(values, counts)` vectors, so a
            // pathological `Dimensions: []` directive carrying a huge metric
            // array does not allocate that array. This also keeps
            // `samples_bounded`'s (0, 0) estimate honest: with no dimension
            // sets, `expansion_estimate()` returns zero on both axes, and
            // `samples()` must allocate nothing.
            if directive.dimension_sets.is_empty() {
                continue;
            }
            for metric in &directive.metrics {
                // Safe: `parse` validated presence + shape of every metric. The
                // fallback to empties keeps this infallible even if an
                // `EmfDocument` were hand-built with a missing member.
                let (values, counts) = self
                    .members
                    .get(&metric.name)
                    .and_then(|v| metric_values(&metric.name, v).ok())
                    .unwrap_or((Vec::new(), None));
                for set in &directive.dimension_sets {
                    let dimensions = set
                        .iter()
                        .filter_map(|key| {
                            self.members
                                .get(key)
                                .and_then(Value::as_str)
                                .map(|s| (key.clone(), s.to_string()))
                        })
                        .collect();
                    out.push(EmfSample {
                        namespace: directive.namespace.clone(),
                        metric_name: metric.name.clone(),
                        unit: metric.unit.clone(),
                        storage_resolution: metric.storage_resolution,
                        dimensions,
                        values: values.clone(),
                        counts: counts.clone(),
                        timestamp: self.timestamp,
                    });
                }
            }
        }
        out
    }

    /// Length-only pre-estimate of what [`EmfDocument::samples`] would
    /// materialize, computed with **saturating** arithmetic so a pathological
    /// document can never overflow either count into a small value.
    ///
    /// Returns `(samples, values)` where `samples` is the total flattened sample
    /// count (`Σ directive metrics.len() × dimension_sets.len()`) and `values`
    /// is the total `f64` element count cloned across every sample's `values`
    /// AND `counts` arrays (`Σ directive Σ metric member-numeric-len ×
    /// dimension_sets.len()`, where `member-numeric-len` is `Values.len() +
    /// Counts.len()` for histogram members and the array length for plain
    /// arrays).
    ///
    /// The per-metric element count is read from the member shape without
    /// cloning the arrays, so this is cheap regardless of how large the
    /// expansion would be.
    ///
    /// For documents that came through [`parse`] this is an exact
    /// pre-estimate of what `samples()` will allocate. For a hand-built
    /// [`EmfDocument`] with a malformed member shape (which [`parse`] would
    /// have rejected), the estimator is **conservative over-count**: a
    /// `Value::Array` whose elements are not all numbers is counted by its
    /// length here, even though `samples()` would discard it via the
    /// `metric_values(...).ok()` empty-fallback. That means `samples_bounded`
    /// can reject such a document while `samples()` would have materialized
    /// it as empty — a safer asymmetry than the reverse.
    fn expansion_estimate(&self) -> (usize, usize) {
        let mut samples: usize = 0;
        let mut values: usize = 0;
        for directive in &self.directives {
            let sets = directive.dimension_sets.len();
            for metric in &directive.metrics {
                samples = samples.saturating_add(sets);
                let value_len = self
                    .members
                    .get(&metric.name)
                    .map_or(0, metric_numeric_element_len);
                values = values.saturating_add(value_len.saturating_mul(sets));
            }
        }
        (samples, values)
    }

    /// Bounded, DoS-safe alternative to [`EmfDocument::samples`].
    ///
    /// Computes a length-only pre-estimate of the flattened expansion (see
    /// [`EmfDocument::samples`] for the amplification model) and refuses to
    /// allocate when it would exceed either bound:
    ///
    /// - `max_samples` caps the total flattened sample count
    ///   (`Σ directive metrics.len() × dimension_sets.len()`).
    /// - `max_values` caps the total `f64` element count cloned across every
    ///   sample's `values` AND `counts` arrays
    ///   (`Σ directive Σ metric member-numeric-len × dimension_sets.len()`,
    ///   where histogram members contribute `Values.len() + Counts.len()` —
    ///   matching the two clones [`EmfDocument::samples`] performs per
    ///   dimension set).
    ///
    /// When the estimate is within both bounds the result is **identical** to
    /// [`EmfDocument::samples`] for a valid document. The estimate uses
    /// saturating arithmetic, so an adversarial body is rejected rather than
    /// wrapping past the cap.
    ///
    /// # What is *not* bounded by this method
    ///
    /// [`EmfDocument::samples`] also clones several `String` fields per
    /// sample — each dimension key/value, plus the directive's `namespace`,
    /// the metric's `name`, and its optional `unit` — and those allocations
    /// are **not** counted by `max_values` (which bounds f64 elements, not
    /// bytes). [`parse`] does **not** enforce any of those per-string
    /// lengths: a 100 MiB JSON string in a dimension value, namespace, or
    /// metric name parses cleanly and is then cloned per sample, so a
    /// document can pass both length caps here and still amplify into
    /// gigabytes of string cloning. Use
    /// [`EmfDocument::samples_bounded_bytes`] — this method plus a byte-level
    /// metadata cap — when consuming untrusted input. In either case callers
    /// MUST also cap the input JSON size upstream (the natural place is the
    /// HTTP request body limit, e.g. 1 MiB); these bounds are the second line
    /// of defence, not the first. This method is retained as the cheaper
    /// variant for input whose string sizes are already bounded elsewhere; it
    /// is intentionally scoped to the f64 expansion model.
    ///
    /// # Errors
    ///
    /// Returns [`EmfError::ExpansionTooLarge`] — *before any materialization or
    /// cloning* — if `samples > max_samples` or `values > max_values`.
    pub fn samples_bounded(
        &self,
        max_samples: usize,
        max_values: usize,
    ) -> Result<Vec<EmfSample>, EmfError> {
        let (samples, values) = self.expansion_estimate();
        if samples > max_samples || values > max_values {
            return Err(EmfError::ExpansionTooLarge {
                samples,
                values,
                max_samples,
                max_values,
            });
        }
        Ok(self.samples())
    }

    /// Pre-estimate of the metadata **string content bytes**
    /// [`EmfDocument::samples`] would clone, computed with saturating
    /// arithmetic and without materializing anything.
    ///
    /// For each flattened sample (one per directive × metric × dimension-set)
    /// `samples()` clones: the directive's `namespace`, the metric `name`,
    /// its optional `unit`, and every resolved dimension `(key, value)` pair
    /// of the sample's dimension set. This sums those `str::len()`s.
    ///
    /// Exactness: for documents that came through [`parse`] this matches what
    /// `samples()` clones byte-for-byte. For a hand-built [`EmfDocument`], a
    /// dimension key whose member is missing or not a string contributes 0 —
    /// which is still exact, because `samples()` skips that pair entirely
    /// (neither key nor value is cloned). Directives with no dimension sets
    /// contribute 0, mirroring `samples()` emitting nothing for them.
    ///
    /// Only string *content* bytes are counted: per-`String`/`Vec` container
    /// overhead (3 words each) and the `f64` payload (bounded separately by
    /// `max_values`) are not included.
    fn metadata_bytes_estimate(&self) -> usize {
        let mut bytes: usize = 0;
        for directive in &self.directives {
            if directive.dimension_sets.is_empty() {
                // No samples emitted for this directive — see samples().
                continue;
            }
            // Dimension (key, value) clone cost of ONE pass over all this
            // directive's dimension sets; incurred once per metric below.
            let mut sets_dim_bytes: usize = 0;
            for set in &directive.dimension_sets {
                for key in set {
                    if let Some(value) = self.members.get(key).and_then(Value::as_str) {
                        sets_dim_bytes = sets_dim_bytes
                            .saturating_add(key.len())
                            .saturating_add(value.len());
                    }
                }
            }
            let sets = directive.dimension_sets.len();
            for metric in &directive.metrics {
                let per_sample_fixed = directive
                    .namespace
                    .len()
                    .saturating_add(metric.name.len())
                    .saturating_add(metric.unit.as_deref().map_or(0, str::len));
                bytes = bytes
                    .saturating_add(per_sample_fixed.saturating_mul(sets))
                    .saturating_add(sets_dim_bytes);
            }
        }
        bytes
    }

    /// Byte-aware variant of [`EmfDocument::samples_bounded`]: everything that
    /// method bounds, **plus** a cap on the metadata string content bytes that
    /// flattening would clone.
    ///
    /// [`EmfDocument::samples`] clones several `String` fields per sample —
    /// the directive's `namespace`, the metric `name`, its optional `unit`,
    /// and every resolved dimension `(key, value)` pair. Those bytes are
    /// multiplied by the dimension-set fan-out, so a document that stays
    /// comfortably inside `max_samples`/`max_values` (e.g. one scalar metric
    /// across 4 096 dimension sets, each resolving to a 1 MiB string) can
    /// still amplify into gigabytes of string cloning. `max_metadata_bytes`
    /// closes that gap: the estimate is computed pre-materialization with
    /// saturating arithmetic, and for parsed documents it matches what
    /// `samples()` would clone byte-for-byte.
    ///
    /// When all three caps pass, the result is **identical** to
    /// [`EmfDocument::samples`] for a valid document.
    ///
    /// # What is *not* bounded by this method
    ///
    /// - Per-`String`/`Vec` container overhead (3 words each) and allocator
    ///   slack are not counted — only string content bytes. Leave headroom in
    ///   the cap rather than sizing it to your exact memory budget.
    /// - The parse-time footprint of the document itself: [`parse`] does not
    ///   enforce any input-size limit, so callers consuming *untrusted* EMF
    ///   MUST still cap the input JSON size upstream (the natural place is
    ///   the HTTP request body limit, e.g. 1 MiB). This method bounds the
    ///   *expansion*, not the input.
    ///
    /// # Errors
    ///
    /// Returns — *before any materialization or cloning*:
    ///
    /// - [`EmfError::ExpansionTooLarge`] if the length-only estimate exceeds
    ///   `max_samples` or `max_values` (same as
    ///   [`EmfDocument::samples_bounded`]; length overruns keep this variant).
    /// - [`EmfError::MetadataTooLarge`] if the metadata byte estimate exceeds
    ///   `max_metadata_bytes`.
    pub fn samples_bounded_bytes(
        &self,
        max_samples: usize,
        max_values: usize,
        max_metadata_bytes: usize,
    ) -> Result<Vec<EmfSample>, EmfError> {
        let (samples, values) = self.expansion_estimate();
        if samples > max_samples || values > max_values {
            return Err(EmfError::ExpansionTooLarge {
                samples,
                values,
                max_samples,
                max_values,
            });
        }
        let metadata_bytes = self.metadata_bytes_estimate();
        if metadata_bytes > max_metadata_bytes {
            return Err(EmfError::MetadataTooLarge {
                metadata_bytes,
                max_metadata_bytes,
            });
        }
        Ok(self.samples())
    }
}

/// Number of `f64` elements a metric member contributes per sample, without
/// cloning the arrays.
///
/// Mirrors the shapes accepted by [`metric_values`]: a scalar number counts
/// as 1, a plain array as its length (the element type is **not** checked
/// here — `parse()` has already gated it), and the histogram object form
/// (`{ "Values": [...], "Counts": [...] }`) as `Values.len() + Counts.len()`
/// — because [`EmfDocument::samples`] clones BOTH arrays once per dimension
/// set, the estimate must include both.
///
/// For documents that came through [`parse`] this is exact (only the
/// accepted shapes survive parse). For a hand-built [`EmfDocument`] with a
/// malformed member shape, the result is **conservative**: a `Value::Array`
/// of non-numbers, or a histogram object whose `Counts` is not an array,
/// can still cause an over-count (`samples()` would empty-fallback, but
/// `samples_bounded()` may then reject). Only an outright non-array /
/// non-scalar / non-object member returns 0. This is the safer asymmetry.
fn metric_numeric_element_len(value: &Value) -> usize {
    match value {
        Value::Number(_) => 1,
        Value::Array(items) => items.len(),
        Value::Object(obj) => {
            let values = match obj.get("Values") {
                Some(Value::Array(items)) => items.len(),
                _ => return 0,
            };
            // Counts is optional in the histogram form; treat as 0 when absent
            // (samples() returns counts=None in that case, no extra clone).
            let counts = match obj.get("Counts") {
                Some(Value::Array(items)) => items.len(),
                _ => 0,
            };
            values.saturating_add(counts)
        }
        _ => 0,
    }
}

/// A fluent builder for emitting EMF documents.
///
/// ```
/// use s4_emf::{EmfBuilder, MetricDefinition, MetricDirective};
///
/// let doc = EmfBuilder::new(1_574_109_732_004)
///     .metric_directive(MetricDirective {
///         namespace: "MyApp".into(),
///         dimension_sets: vec![vec!["service".into()]],
///         metrics: vec![MetricDefinition {
///             name: "latency".into(),
///             unit: Some("Milliseconds".into()),
///             storage_resolution: None,
///         }],
///     })
///     .dimension("service", "checkout")
///     .metric_value("latency", 100.0)
///     .metadata("requestId", serde_json::json!("abc-123"))
///     .build()
///     .expect("valid");
/// # let _ = doc;
/// ```
#[derive(Debug, Clone, Default)]
pub struct EmfBuilder {
    timestamp: i64,
    directives: Vec<MetricDirective>,
    members: Map<String, Value>,
    /// First metric member that was given a non-finite (`NaN`/`±Inf`) value.
    ///
    /// The fluent setters stay infallible; the offence is recorded here and
    /// surfaced by [`EmfBuilder::build`] as
    /// [`EmfError::NonFiniteMetricValue`]. Deliberately sticky: overwriting
    /// the member with a finite value later does NOT clear it — the caller
    /// already tried to emit unrepresentable data once, and silently
    /// forgetting that would reintroduce the misreporting this guards
    /// against. Construct a fresh builder instead.
    non_finite_metric: Option<String>,
}

impl EmfBuilder {
    /// Start a new builder at the given epoch-milliseconds timestamp.
    #[must_use]
    pub fn new(timestamp_ms: i64) -> Self {
        Self {
            timestamp: timestamp_ms,
            directives: Vec::new(),
            members: Map::new(),
            non_finite_metric: None,
        }
    }

    /// Append a metric directive (namespace + dimension sets + metric defs).
    #[must_use]
    pub fn metric_directive(mut self, directive: MetricDirective) -> Self {
        self.directives.push(directive);
        self
    }

    /// Set a dimension member to a string value.
    #[must_use]
    pub fn dimension(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.members.insert(key.into(), Value::String(value.into()));
        self
    }

    /// Set a scalar metric value.
    ///
    /// A non-finite `value` (`NaN`/`±Inf`) is unrepresentable in JSON; it is
    /// recorded and [`EmfBuilder::build`] will return
    /// [`EmfError::NonFiniteMetricValue`] naming this member (this method
    /// stays infallible so the fluent chain is uninterrupted).
    #[must_use]
    pub fn metric_value(mut self, name: impl Into<String>, value: f64) -> Self {
        let name = name.into();
        if !value.is_finite() {
            self.record_non_finite(&name);
        }
        self.members.insert(name, json_number(value));
        self
    }

    /// Set an array-valued metric, with an optional parallel `Counts` array
    /// (the high-cardinality histogram form). When `counts` is supplied, the
    /// member is emitted as `{ "Values": [...], "Counts": [...] }`; otherwise
    /// as a plain array.
    ///
    /// A non-finite element (`NaN`/`±Inf`) in `values` OR `counts` is
    /// unrepresentable in JSON; it is recorded and [`EmfBuilder::build`] will
    /// return [`EmfError::NonFiniteMetricValue`] naming this member (this
    /// method stays infallible so the fluent chain is uninterrupted).
    #[must_use]
    pub fn metric_values(
        mut self,
        name: impl Into<String>,
        values: Vec<f64>,
        counts: Option<Vec<f64>>,
    ) -> Self {
        let name = name.into();
        if values
            .iter()
            .chain(counts.iter().flatten())
            .any(|v| !v.is_finite())
        {
            self.record_non_finite(&name);
        }
        let value = match counts {
            Some(counts) => {
                let mut obj = Map::new();
                obj.insert("Values".into(), number_value_array(&values));
                obj.insert("Counts".into(), number_value_array(&counts));
                Value::Object(obj)
            }
            None => number_value_array(&values),
        };
        self.members.insert(name, value);
        self
    }

    /// Set an arbitrary non-metric metadata member (e.g. `requestId`).
    ///
    /// The member may also serve as a metric or dimension value if a
    /// directive references it — [`EmfBuilder::build`] validates its shape
    /// either way, so an unusable value (e.g. `null` referenced as a metric)
    /// is rejected at build time rather than surviving to [`parse`]. The
    /// reserved key `_aws` is rejected by `build` with
    /// [`EmfError::ReservedMemberName`].
    #[must_use]
    pub fn metadata(mut self, key: impl Into<String>, value: Value) -> Self {
        self.members.insert(key.into(), value);
        self
    }

    /// Record the first metric member that received a non-finite value.
    fn record_non_finite(&mut self, name: &str) {
        if self.non_finite_metric.is_none() {
            self.non_finite_metric = Some(name.to_string());
        }
    }

    /// Build the EMF document as a [`serde_json::Value`].
    ///
    /// Validates the same invariants [`parse`] enforces — every directive
    /// reference resolves to a member AND that member has a usable shape
    /// (via the same validators `parse` uses) — plus two builder-only rules:
    /// no metric member may have received a non-finite value, and the member
    /// map may not contain the reserved key `_aws` (which this method writes
    /// itself). A built document therefore always round-trips through
    /// [`parse`].
    ///
    /// # Errors
    ///
    /// - [`EmfError::NonFiniteMetricValue`] if any metric setter was given a
    ///   `NaN`/`±Inf` (sticky — see [`EmfBuilder`]'s field docs).
    /// - [`EmfError::ReservedMemberName`] if a member is named `_aws`.
    /// - [`EmfError::UnsetMember`] if a directive references a metric or
    ///   dimension that was never supplied.
    /// - [`EmfError::BadMetricValue`] / [`EmfError::CountsLengthMismatch`] /
    ///   [`EmfError::BadDimensionValue`] if a referenced member (typically
    ///   one injected via [`EmfBuilder::metadata`]) has a shape [`parse`]
    ///   would reject.
    pub fn build(&self) -> Result<Value, EmfError> {
        if let Some(name) = &self.non_finite_metric {
            return Err(EmfError::NonFiniteMetricValue { name: name.clone() });
        }
        if self.members.contains_key(AWS_KEY) {
            return Err(EmfError::ReservedMemberName);
        }

        // Same memoization rationale as `parse`: shape validation is
        // type-only but O(len) for arrays, and the same member is often
        // referenced from many directives / dimension sets.
        let mut validated_metrics: std::collections::HashSet<&str> =
            std::collections::HashSet::new();
        let mut validated_dimensions: std::collections::HashSet<&str> =
            std::collections::HashSet::new();
        for directive in &self.directives {
            for metric in &directive.metrics {
                if !validated_metrics.insert(metric.name.as_str()) {
                    continue;
                }
                let value =
                    self.members
                        .get(&metric.name)
                        .ok_or_else(|| EmfError::UnsetMember {
                            kind: "metric",
                            name: metric.name.clone(),
                        })?;
                validate_metric_value(&metric.name, value)?;
            }
            for set in &directive.dimension_sets {
                for key in set {
                    if !validated_dimensions.insert(key.as_str()) {
                        continue;
                    }
                    let value = self.members.get(key).ok_or_else(|| EmfError::UnsetMember {
                        kind: "dimension",
                        name: key.clone(),
                    })?;
                    validate_dimension_value(key, value)?;
                }
            }
        }

        let aws = AwsBlock {
            timestamp: self.timestamp,
            cloud_watch_metrics: self.directives.clone(),
        };

        let mut root = self.members.clone();
        root.insert(AWS_KEY.to_string(), serde_json::to_value(&aws)?);
        Ok(Value::Object(root))
    }

    /// Build and serialize the document to a compact JSON string.
    ///
    /// # Errors
    ///
    /// As [`EmfBuilder::build`], plus any serialization error.
    pub fn to_string(&self) -> Result<String, EmfError> {
        Ok(serde_json::to_string(&self.build()?)?)
    }

    /// Build and serialize the document to compact JSON bytes.
    ///
    /// # Errors
    ///
    /// As [`EmfBuilder::build`], plus any serialization error.
    pub fn to_vec(&self) -> Result<Vec<u8>, EmfError> {
        Ok(serde_json::to_vec(&self.build()?)?)
    }
}

/// Build a JSON number from an `f64`, falling back to `0` for non-finite input
/// (JSON has no representation for NaN/±Inf).
///
/// The `0` fallback is unreachable in practice: every builder path that
/// accepts an `f64` records non-finite input via
/// `EmfBuilder::record_non_finite`, and `build()` then refuses to emit
/// ([`EmfError::NonFiniteMetricValue`]) before serialization runs. It is kept
/// as defence in depth so a future call site that forgets the recording step
/// degrades to a wrong number rather than a panic.
fn json_number(v: f64) -> Value {
    serde_json::Number::from_f64(v).map_or(Value::Number(0.into()), Value::Number)
}

/// Build a JSON array of numbers from a slice of `f64`.
fn number_value_array(values: &[f64]) -> Value {
    Value::Array(values.iter().copied().map(json_number).collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const CANONICAL: &str = r#"
    {
      "_aws": {
        "Timestamp": 1574109732004,
        "CloudWatchMetrics": [
          {
            "Namespace": "MyApp",
            "Dimensions": [ ["functionVersion"], ["functionVersion","service"] ],
            "Metrics": [ {"Name":"latency","Unit":"Milliseconds","StorageResolution":60} ]
          }
        ]
      },
      "functionVersion": "$LATEST",
      "service": "checkout",
      "latency": 100,
      "requestId": "989ffbf8-9ace-4817-a57c-e4dd734019ee"
    }
    "#;

    #[test]
    fn parses_canonical_directive_shape() {
        let doc = parse(CANONICAL.as_bytes()).unwrap();
        assert_eq!(doc.timestamp, 1_574_109_732_004);
        assert_eq!(doc.directives.len(), 1);

        let d = &doc.directives[0];
        assert_eq!(d.namespace, "MyApp");
        assert_eq!(
            d.dimension_sets,
            vec![
                vec!["functionVersion".to_string()],
                vec!["functionVersion".to_string(), "service".to_string()],
            ]
        );
        assert_eq!(d.metrics.len(), 1);
        assert_eq!(d.metrics[0].name, "latency");
        assert_eq!(d.metrics[0].unit.as_deref(), Some("Milliseconds"));
        assert_eq!(d.metrics[0].storage_resolution, Some(60));
    }

    #[test]
    fn samples_flatten_per_dimension_set() {
        let doc = parse(CANONICAL.as_bytes()).unwrap();
        let samples = doc.samples();
        // 1 directive × 1 metric × 2 dimension sets.
        assert_eq!(samples.len(), 2);

        let first = &samples[0];
        assert_eq!(first.namespace, "MyApp");
        assert_eq!(first.metric_name, "latency");
        assert_eq!(first.unit.as_deref(), Some("Milliseconds"));
        assert_eq!(first.storage_resolution, Some(60));
        assert_eq!(first.values, vec![100.0]);
        assert_eq!(first.counts, None);
        assert_eq!(first.timestamp, 1_574_109_732_004);
        assert_eq!(
            first.dimensions,
            vec![("functionVersion".to_string(), "$LATEST".to_string())]
        );

        let second = &samples[1];
        assert_eq!(
            second.dimensions,
            vec![
                ("functionVersion".to_string(), "$LATEST".to_string()),
                ("service".to_string(), "checkout".to_string()),
            ]
        );
        assert_eq!(second.values, vec![100.0]);
    }

    #[test]
    fn metadata_member_preserved_but_not_a_sample() {
        let doc = parse(CANONICAL.as_bytes()).unwrap();
        // requestId is preserved in the member map...
        assert_eq!(
            doc.members.get("requestId").and_then(Value::as_str),
            Some("989ffbf8-9ace-4817-a57c-e4dd734019ee")
        );
        // ...but never surfaces as a metric sample.
        assert!(doc.samples().iter().all(|s| s.metric_name != "requestId"));
    }

    #[test]
    fn array_valued_metric_with_counts() {
        let json = r#"
        {
          "_aws": {
            "Timestamp": 100,
            "CloudWatchMetrics": [
              {
                "Namespace": "App",
                "Dimensions": [ [] ],
                "Metrics": [ {"Name":"latency"} ]
              }
            ]
          },
          "latency": { "Values": [1.0, 2.0, 3.0], "Counts": [10, 20, 5] }
        }
        "#;
        let doc = parse(json.as_bytes()).unwrap();
        let samples = doc.samples();
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].values, vec![1.0, 2.0, 3.0]);
        assert_eq!(samples[0].counts, Some(vec![10.0, 20.0, 5.0]));
        // Empty dimension set yields one sample with no dimensions.
        assert!(samples[0].dimensions.is_empty());
    }

    #[test]
    fn array_valued_metric_without_counts() {
        let json = r#"
        {
          "_aws": {
            "Timestamp": 100,
            "CloudWatchMetrics": [
              { "Namespace": "App", "Dimensions": [ [] ], "Metrics": [ {"Name":"x"} ] }
            ]
          },
          "x": [4.0, 5.0]
        }
        "#;
        let doc = parse(json.as_bytes()).unwrap();
        let samples = doc.samples();
        assert_eq!(samples[0].values, vec![4.0, 5.0]);
        assert_eq!(samples[0].counts, None);
    }

    #[test]
    fn err_malformed_json() {
        let err = parse(b"{ not json ").unwrap_err();
        assert!(matches!(err, EmfError::Json(_)), "got {err:?}");
    }

    #[test]
    fn err_root_not_object() {
        let err = parse(b"[1,2,3]").unwrap_err();
        assert!(matches!(err, EmfError::NotAnObject), "got {err:?}");
    }

    #[test]
    fn err_missing_aws_block() {
        let err = parse(br#"{"latency": 1}"#).unwrap_err();
        assert!(matches!(err, EmfError::MissingAwsBlock), "got {err:?}");
    }

    #[test]
    fn err_metric_member_absent() {
        let json = r#"
        {
          "_aws": {
            "Timestamp": 1,
            "CloudWatchMetrics": [
              { "Namespace": "A", "Dimensions": [ [] ], "Metrics": [ {"Name":"missing"} ] }
            ]
          }
        }
        "#;
        let err = parse(json.as_bytes()).unwrap_err();
        assert!(
            matches!(err, EmfError::MissingMember { kind: "metric", ref name } if name == "missing"),
            "got {err:?}"
        );
    }

    #[test]
    fn err_dimension_member_absent() {
        let json = r#"
        {
          "_aws": {
            "Timestamp": 1,
            "CloudWatchMetrics": [
              { "Namespace": "A", "Dimensions": [ ["region"] ], "Metrics": [ {"Name":"x"} ] }
            ]
          },
          "x": 1
        }
        "#;
        let err = parse(json.as_bytes()).unwrap_err();
        assert!(
            matches!(err, EmfError::MissingMember { kind: "dimension", ref name } if name == "region"),
            "got {err:?}"
        );
    }

    #[test]
    fn err_bad_metric_value() {
        let json = r#"
        {
          "_aws": {
            "Timestamp": 1,
            "CloudWatchMetrics": [
              { "Namespace": "A", "Dimensions": [ [] ], "Metrics": [ {"Name":"x"} ] }
            ]
          },
          "x": "not a number"
        }
        "#;
        let err = parse(json.as_bytes()).unwrap_err();
        assert!(
            matches!(err, EmfError::BadMetricValue { ref name } if name == "x"),
            "got {err:?}"
        );
    }

    #[test]
    fn err_bad_dimension_value() {
        let json = r#"
        {
          "_aws": {
            "Timestamp": 1,
            "CloudWatchMetrics": [
              { "Namespace": "A", "Dimensions": [ ["d"] ], "Metrics": [ {"Name":"x"} ] }
            ]
          },
          "x": 1,
          "d": 12345
        }
        "#;
        let err = parse(json.as_bytes()).unwrap_err();
        assert!(
            matches!(err, EmfError::BadDimensionValue { ref name } if name == "d"),
            "got {err:?}"
        );
    }

    #[test]
    fn err_counts_length_mismatch() {
        let json = r#"
        {
          "_aws": {
            "Timestamp": 1,
            "CloudWatchMetrics": [
              { "Namespace": "A", "Dimensions": [ [] ], "Metrics": [ {"Name":"x"} ] }
            ]
          },
          "x": { "Values": [1,2,3], "Counts": [1,2] }
        }
        "#;
        let err = parse(json.as_bytes()).unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::CountsLengthMismatch { ref name, values: 3, counts: 2 } if name == "x"
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn builder_round_trip() {
        let built = EmfBuilder::new(1_574_109_732_004)
            .metric_directive(MetricDirective {
                namespace: "MyApp".into(),
                dimension_sets: vec![
                    vec!["functionVersion".into()],
                    vec!["functionVersion".into(), "service".into()],
                ],
                metrics: vec![MetricDefinition {
                    name: "latency".into(),
                    unit: Some("Milliseconds".into()),
                    storage_resolution: Some(60),
                }],
            })
            .dimension("functionVersion", "$LATEST")
            .dimension("service", "checkout")
            .metric_value("latency", 100.0)
            .metadata("requestId", serde_json::json!("989ffbf8"))
            .build()
            .unwrap();

        let bytes = serde_json::to_vec(&built).unwrap();
        let parsed = parse(&bytes).unwrap();

        assert_eq!(parsed.timestamp, 1_574_109_732_004);
        assert_eq!(parsed.directives.len(), 1);
        assert_eq!(parsed.directives[0].namespace, "MyApp");
        assert_eq!(parsed.directives[0].dimension_sets.len(), 2);

        let samples = parsed.samples();
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].metric_name, "latency");
        assert_eq!(samples[0].values, vec![100.0]);
        assert_eq!(samples[0].unit.as_deref(), Some("Milliseconds"));
        assert_eq!(
            samples[1].dimensions,
            vec![
                ("functionVersion".to_string(), "$LATEST".to_string()),
                ("service".to_string(), "checkout".to_string()),
            ]
        );
        // Metadata preserved through the round trip.
        assert_eq!(
            parsed.members.get("requestId").and_then(Value::as_str),
            Some("989ffbf8")
        );
    }

    #[test]
    fn builder_array_metric_round_trip() {
        let built = EmfBuilder::new(7)
            .metric_directive(MetricDirective {
                namespace: "H".into(),
                dimension_sets: vec![vec![]],
                metrics: vec![MetricDefinition {
                    name: "hist".into(),
                    unit: None,
                    storage_resolution: None,
                }],
            })
            .metric_values("hist", vec![1.0, 2.0, 3.0], Some(vec![10.0, 20.0, 30.0]))
            .build()
            .unwrap();

        let parsed = parse(&serde_json::to_vec(&built).unwrap()).unwrap();
        let samples = parsed.samples();
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].values, vec![1.0, 2.0, 3.0]);
        assert_eq!(samples[0].counts, Some(vec![10.0, 20.0, 30.0]));
    }

    #[test]
    fn builder_rejects_unset_metric() {
        let err = EmfBuilder::new(1)
            .metric_directive(MetricDirective {
                namespace: "A".into(),
                dimension_sets: vec![vec![]],
                metrics: vec![MetricDefinition {
                    name: "ghost".into(),
                    unit: None,
                    storage_resolution: None,
                }],
            })
            .build()
            .unwrap_err();
        assert!(
            matches!(err, EmfError::UnsetMember { kind: "metric", ref name } if name == "ghost"),
            "got {err:?}"
        );
    }

    #[test]
    fn builder_rejects_unset_dimension() {
        let err = EmfBuilder::new(1)
            .metric_directive(MetricDirective {
                namespace: "A".into(),
                dimension_sets: vec![vec!["region".into()]],
                metrics: vec![MetricDefinition {
                    name: "x".into(),
                    unit: None,
                    storage_resolution: None,
                }],
            })
            .metric_value("x", 1.0)
            .build()
            .unwrap_err();
        assert!(
            matches!(err, EmfError::UnsetMember { kind: "dimension", ref name } if name == "region"),
            "got {err:?}"
        );
    }

    #[test]
    fn builder_to_string_and_to_vec_agree() {
        let b = EmfBuilder::new(1)
            .metric_directive(MetricDirective {
                namespace: "A".into(),
                dimension_sets: vec![vec![]],
                metrics: vec![MetricDefinition {
                    name: "x".into(),
                    unit: None,
                    storage_resolution: None,
                }],
            })
            .metric_value("x", 42.0);
        let s = b.to_string().unwrap();
        let v = b.to_vec().unwrap();
        assert_eq!(s.into_bytes(), v);
        // And it parses back.
        let parsed = parse(&v).unwrap();
        assert_eq!(parsed.samples()[0].values, vec![42.0]);
    }

    #[test]
    fn samples_bounded_matches_samples_for_normal_doc() {
        let doc = parse(CANONICAL.as_bytes()).unwrap();
        // 1 directive × 1 metric × 2 dimension sets = 2 samples; 1 value each.
        let bounded = doc.samples_bounded(1_000, 1_000).unwrap();
        assert_eq!(bounded, doc.samples());
        assert_eq!(bounded.len(), 2);
    }

    #[test]
    fn samples_bounded_rejects_value_amplifying_doc_pre_materialization() {
        // A modest 1_000-element value array fanned out over 1_000 repeated
        // dimension sets => 1_000 samples but 1_000_000 values. We set a sample
        // bound high enough to pass and a value bound that trips first, proving
        // the value estimate (not just sample count) gates materialization.
        let big_values: Vec<f64> = (0..1_000).map(f64::from).collect();
        let dimension_sets: Vec<Vec<String>> =
            std::iter::repeat_n(vec!["d".to_string()], 1_000).collect();
        let built = EmfBuilder {
            timestamp: 1,
            directives: vec![MetricDirective {
                namespace: "A".into(),
                dimension_sets,
                metrics: vec![MetricDefinition {
                    name: "x".into(),
                    unit: None,
                    storage_resolution: None,
                }],
            }],
            members: Map::new(),
            non_finite_metric: None,
        }
        .dimension("d", "v")
        .metric_values("x", big_values, None)
        .build()
        .unwrap();
        let doc = parse(&serde_json::to_vec(&built).unwrap()).unwrap();

        // Sample bound is generous; value bound trips.
        let err = doc.samples_bounded(10_000, 1_000).unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::ExpansionTooLarge {
                    samples: 1_000,
                    values: 1_000_000,
                    max_samples: 10_000,
                    max_values: 1_000,
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn samples_bounded_rejects_sample_amplifying_doc() {
        // A scalar metric fanned out over many dimension sets amplifies the
        // sample count (each sample holds only 1 value, so values stay small).
        let dimension_sets: Vec<Vec<String>> =
            std::iter::repeat_n(vec!["d".to_string()], 5_000).collect();
        let built = EmfBuilder {
            timestamp: 1,
            directives: vec![MetricDirective {
                namespace: "A".into(),
                dimension_sets,
                metrics: vec![MetricDefinition {
                    name: "x".into(),
                    unit: None,
                    storage_resolution: None,
                }],
            }],
            members: Map::new(),
            non_finite_metric: None,
        }
        .dimension("d", "v")
        .metric_value("x", 1.0)
        .build()
        .unwrap();
        let doc = parse(&serde_json::to_vec(&built).unwrap()).unwrap();

        // Value bound is generous; the sample bound trips.
        let err = doc.samples_bounded(100, 1_000_000).unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::ExpansionTooLarge {
                    samples: 5_000,
                    values: 5_000,
                    max_samples: 100,
                    max_values: 1_000_000,
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn samples_bounded_boundary_exact_cap_accepted_one_over_rejected() {
        // Canonical doc: 2 samples, 2 values total (1 per sample).
        let doc = parse(CANONICAL.as_bytes()).unwrap();
        let (samples, values) = doc.expansion_estimate();
        assert_eq!((samples, values), (2, 2));

        // Exactly at the cap on both axes: accepted, equals samples().
        assert_eq!(doc.samples_bounded(samples, values).unwrap(), doc.samples());

        // One under the sample cap: rejected on samples.
        let err = doc.samples_bounded(samples - 1, values).unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::ExpansionTooLarge { samples: 2, max_samples, .. } if max_samples == samples - 1
            ),
            "got {err:?}"
        );

        // One under the value cap: rejected on values.
        let err = doc.samples_bounded(samples, values - 1).unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::ExpansionTooLarge { values: 2, max_values, .. } if max_values == values - 1
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn parse_memoizes_repeated_metric_references_across_directives() {
        // Same metric `x` referenced from 3 directives; even with a 50k-element
        // Values array, `validate_metric_value` runs at most once for `x`.
        // We can't observe the call count directly, so we verify the
        // functional outcome (parse succeeds and round-trips all directives).
        let values: Vec<f64> = (0..50_000).map(f64::from).collect();
        let json = serde_json::json!({
            "_aws": {
                "Timestamp": 1_i64,
                "CloudWatchMetrics": [
                    { "Namespace": "A", "Dimensions": [["d"]], "Metrics": [{ "Name": "x" }] },
                    { "Namespace": "B", "Dimensions": [["d"]], "Metrics": [{ "Name": "x" }] },
                    { "Namespace": "C", "Dimensions": [["d"]], "Metrics": [{ "Name": "x" }] },
                ],
            },
            "d": "v",
            "x": values,
        });
        let doc = parse(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert_eq!(doc.directives.len(), 3);
    }

    #[test]
    fn parse_memoizes_repeated_dimension_references_across_sets() {
        // Same dimension key `d` referenced from many dimension sets; the
        // validator runs at most once.
        let json = serde_json::json!({
            "_aws": {
                "Timestamp": 1_i64,
                "CloudWatchMetrics": [{
                    "Namespace": "A",
                    "Dimensions": [["d"], ["d", "e"], ["d"], ["e", "d"]],
                    "Metrics": [{ "Name": "x" }],
                }],
            },
            "d": "1",
            "e": "2",
            "x": 1.0,
        });
        let doc = parse(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert_eq!(doc.directives[0].dimension_sets.len(), 4);
    }

    #[test]
    fn parse_rejects_malformed_metric_array_without_materializing_values() {
        // A 100k-element array with a single non-number element near the end:
        // the non-allocating validator must reject it without allocating the
        // `Vec<f64>`. Functionally this just verifies the error path; the
        // allocation-free guarantee lives in the implementation choice
        // (`validate_metric_value` instead of `metric_values`).
        let mut arr: Vec<Value> = (0..100_000).map(|i| Value::from(i as f64)).collect();
        arr.push(Value::String("not a number".into()));
        let json = serde_json::json!({
            "_aws": {
                "Timestamp": 1_i64,
                "CloudWatchMetrics": [{
                    "Namespace": "A",
                    "Dimensions": [["d"]],
                    "Metrics": [{ "Name": "x" }],
                }],
            },
            "d": "v",
            "x": arr,
        });
        let err = parse(&serde_json::to_vec(&json).unwrap()).unwrap_err();
        assert!(
            matches!(err, EmfError::BadMetricValue { ref name } if name == "x"),
            "expected BadMetricValue, got {err:?}"
        );
    }

    #[test]
    fn parse_validates_histogram_length_mismatch_without_materializing() {
        // Histogram with Values.len() != Counts.len() must be rejected by the
        // non-allocating validator with CountsLengthMismatch.
        let values: Vec<f64> = (0..1_000).map(f64::from).collect();
        let counts: Vec<f64> = (0..999).map(f64::from).collect();
        let json = serde_json::json!({
            "_aws": {
                "Timestamp": 1_i64,
                "CloudWatchMetrics": [{
                    "Namespace": "A",
                    "Dimensions": [["d"]],
                    "Metrics": [{ "Name": "x" }],
                }],
            },
            "d": "v",
            "x": { "Values": values, "Counts": counts },
        });
        let err = parse(&serde_json::to_vec(&json).unwrap()).unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::CountsLengthMismatch {
                    ref name,
                    values: 1_000,
                    counts: 999,
                } if name == "x"
            ),
            "expected CountsLengthMismatch, got {err:?}"
        );
    }

    #[test]
    fn samples_does_not_allocate_metric_array_when_dimension_sets_is_empty() {
        // A directive with `Dimensions: []` emits 0 samples; even a huge
        // `Values` array under it must not be cloned by `samples()`.
        // `samples_bounded(0, 0)` must therefore accept and return empty.
        let huge_values: Vec<f64> = (0..100_000).map(f64::from).collect();
        let json = serde_json::json!({
            "_aws": {
                "Timestamp": 1_i64,
                "CloudWatchMetrics": [{
                    "Namespace": "A",
                    "Dimensions": [],
                    "Metrics": [{ "Name": "x" }],
                }],
            },
            "x": huge_values,
        });
        let doc = parse(&serde_json::to_vec(&json).unwrap()).unwrap();

        assert_eq!(doc.expansion_estimate(), (0, 0));
        // Cap of (0, 0) accepts and returns empty without cloning the values.
        let out = doc.samples_bounded(0, 0).unwrap();
        assert!(out.is_empty(), "empty dimension_sets must yield no samples");
        // Same outcome via samples() directly.
        assert!(doc.samples().is_empty());
    }

    #[test]
    fn samples_bounded_counts_histogram_counts_array_in_value_estimate() {
        // Histogram form: `samples()` clones BOTH Values and Counts per
        // dimension set, so the estimate must include both. A document with
        // 4 Values + 4 Counts across 3 dimension sets expands to 8 × 3 = 24
        // f64 elements; capping at 23 must reject.
        let json = serde_json::json!({
            "_aws": {
                "Timestamp": 1_574_109_732_004_i64,
                "CloudWatchMetrics": [{
                    "Namespace": "A",
                    "Dimensions": [["d1"], ["d2"], ["d3"]],
                    "Metrics": [{ "Name": "lat" }],
                }],
            },
            "d1": "x", "d2": "y", "d3": "z",
            "lat": { "Values": [1.0, 2.0, 3.0, 4.0], "Counts": [1.0, 1.0, 1.0, 1.0] },
        });
        let doc = parse(&serde_json::to_vec(&json).unwrap()).unwrap();

        let (samples, values) = doc.expansion_estimate();
        assert_eq!(
            (samples, values),
            (3, 24),
            "histogram estimate must count Values + Counts"
        );

        // Cap exactly at the inclusive total: accepted.
        let ok = doc.samples_bounded(samples, values).unwrap();
        assert_eq!(ok.len(), 3);

        // Cap one under the true element count (i.e. only Values would fit,
        // Counts pushes over): rejected.
        let err = doc.samples_bounded(samples, values - 1).unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::ExpansionTooLarge {
                    values: 24,
                    max_values: 23,
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn expansion_estimate_uses_saturating_arithmetic() {
        // A scalar metric declared across usize::MAX dimension sets is not
        // physically constructible, but we can still exercise the saturating
        // path by checking the estimate does not panic / wrap for a large but
        // buildable fan-out, and that the over-large doc is always rejected.
        let big_values: Vec<f64> = (0..2_000).map(f64::from).collect();
        let dimension_sets: Vec<Vec<String>> =
            std::iter::repeat_n(vec!["d".to_string()], 2_000).collect();
        let built = EmfBuilder {
            timestamp: 1,
            directives: vec![MetricDirective {
                namespace: "A".into(),
                dimension_sets,
                metrics: vec![MetricDefinition {
                    name: "x".into(),
                    unit: None,
                    storage_resolution: None,
                }],
            }],
            members: Map::new(),
            non_finite_metric: None,
        }
        .dimension("d", "v")
        .metric_values("x", big_values, None)
        .build()
        .unwrap();
        let doc = parse(&serde_json::to_vec(&built).unwrap()).unwrap();
        // 2_000 samples, 2_000 * 2_000 = 4_000_000 values.
        assert_eq!(doc.expansion_estimate(), (2_000, 4_000_000));
        // Rejected with a tight value bound, before any 4M-element allocation.
        assert!(doc.samples_bounded(2_000, 1).is_err());
    }

    // ---- Finding 1: metadata (string) byte amplification --------------------

    /// One scalar metric fanned out over `sets` copies of a single-dimension
    /// set whose member value is `value_len` bytes long: tiny on the
    /// (samples, values) axes, huge on the cloned-string axis.
    fn string_amplifying_doc(sets: usize, value_len: usize) -> EmfDocument {
        let dimension_sets: Vec<Vec<String>> =
            std::iter::repeat_n(vec!["d".to_string()], sets).collect();
        let json = serde_json::json!({
            "_aws": {
                "Timestamp": 1_i64,
                "CloudWatchMetrics": [{
                    "Namespace": "A",
                    "Dimensions": dimension_sets,
                    "Metrics": [{ "Name": "x" }],
                }],
            },
            "d": "v".repeat(value_len),
            "x": 5.0,
        });
        parse(&serde_json::to_vec(&json).unwrap()).unwrap()
    }

    /// Total string content bytes `samples()` actually cloned for one sample.
    fn cloned_metadata_bytes(s: &EmfSample) -> usize {
        s.namespace.len()
            + s.metric_name.len()
            + s.unit.as_deref().map_or(0, str::len)
            + s.dimensions
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>()
    }

    #[test]
    fn samples_bounded_alone_does_not_bound_metadata_bytes() {
        // Gap demonstration (this test passes both before and after the fix —
        // it documents WHY `samples_bounded_bytes` exists): 64 samples / 64
        // values sail through generous length-only caps, yet `samples()`
        // clones ~6.4 MB of dimension-value strings.
        let doc = string_amplifying_doc(64, 100_000);
        let samples = doc.samples_bounded(4_096, 65_536).unwrap();
        let cloned: usize = samples.iter().map(cloned_metadata_bytes).sum();
        // Per sample: "A" (1) + "x" (1) + no unit + "d" (1) + 100_000.
        assert_eq!(cloned, 64 * 100_003);
        assert!(
            cloned > 1 << 20,
            "string amplification passes the length-only caps: {cloned} bytes cloned"
        );
    }

    #[test]
    fn samples_bounded_bytes_rejects_string_amplifying_doc_pre_materialization() {
        let doc = string_amplifying_doc(64, 100_000);
        // Length caps pass (64 samples, 64 values); the byte cap must trip.
        let err = doc
            .samples_bounded_bytes(4_096, 65_536, 1 << 20)
            .unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::MetadataTooLarge {
                    metadata_bytes: 6_400_192,
                    max_metadata_bytes: 1_048_576,
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn samples_bounded_bytes_happy_path_matches_samples() {
        let doc = parse(CANONICAL.as_bytes()).unwrap();
        let out = doc.samples_bounded_bytes(1_000, 1_000, 1 << 20).unwrap();
        assert_eq!(out, doc.samples());
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn samples_bounded_bytes_boundary_exact_cap_accepted_one_under_rejected() {
        // Pins the strict-inequality boundary on ALL THREE caps: a cap set
        // exactly at the estimate must accept (`>` — a `>=` mutation rejects
        // here), and one under must reject with the matching variant.
        let doc = parse(CANONICAL.as_bytes()).unwrap();
        let (samples_est, values_est) = doc.expansion_estimate();
        assert_eq!((samples_est, values_est), (2, 2));
        let bytes_est: usize = doc.samples().iter().map(cloned_metadata_bytes).sum();

        // All three caps exactly at the estimates: accepted, identical to
        // samples().
        assert_eq!(
            doc.samples_bounded_bytes(samples_est, values_est, bytes_est)
                .unwrap(),
            doc.samples()
        );

        // One under the SAMPLE cap: ExpansionTooLarge on the samples axis.
        let err = doc
            .samples_bounded_bytes(samples_est - 1, values_est, bytes_est)
            .unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::ExpansionTooLarge { samples, max_samples, .. }
                    if samples == samples_est && max_samples == samples_est - 1
            ),
            "got {err:?}"
        );

        // One under the VALUE cap: ExpansionTooLarge on the values axis.
        let err = doc
            .samples_bounded_bytes(samples_est, values_est - 1, bytes_est)
            .unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::ExpansionTooLarge { values, max_values, .. }
                    if values == values_est && max_values == values_est - 1
            ),
            "got {err:?}"
        );

        // One under the METADATA byte cap: rejected with the exact estimate.
        let err = doc
            .samples_bounded_bytes(samples_est, values_est, bytes_est - 1)
            .unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::MetadataTooLarge { metadata_bytes, max_metadata_bytes }
                    if metadata_bytes == bytes_est && max_metadata_bytes == bytes_est - 1
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn samples_bounded_bytes_sample_and_value_overruns_stay_expansion_too_large() {
        let doc = string_amplifying_doc(64, 10);
        // Sample cap trips first → ExpansionTooLarge, not MetadataTooLarge,
        // even with a zero byte budget.
        let err = doc.samples_bounded_bytes(1, 65_536, 0).unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::ExpansionTooLarge {
                    samples: 64,
                    max_samples: 1,
                    ..
                }
            ),
            "got {err:?}"
        );
        // Value cap trips → same.
        let err = doc.samples_bounded_bytes(4_096, 1, 0).unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::ExpansionTooLarge {
                    values: 64,
                    max_values: 1,
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn samples_bounded_bytes_missing_or_nonstring_dimension_contributes_zero() {
        // Hand-built doc (parse() would reject it): dimension `ghost` has no
        // member, `num` resolves to a number. `samples()` skips both pairs
        // entirely (no key clone either), so the 0-byte contribution is exact
        // — the tightest cap that fits namespace + metric name must accept.
        let mut members = Map::new();
        members.insert("x".into(), Value::from(1.0));
        members.insert("num".into(), Value::from(7));
        let doc = EmfDocument {
            timestamp: 1,
            directives: vec![MetricDirective {
                namespace: "A".into(),
                dimension_sets: vec![vec!["ghost".into(), "num".into()]],
                metrics: vec![MetricDefinition {
                    name: "x".into(),
                    unit: None,
                    storage_resolution: None,
                }],
            }],
            members,
        };
        // Estimate: "A" (1) + "x" (1) + 0 dims = 2 bytes.
        let samples = doc.samples_bounded_bytes(10, 10, 2).unwrap();
        assert_eq!(samples.len(), 1);
        assert!(samples[0].dimensions.is_empty());
    }

    // ---- Finding 2: non-finite metric values in the builder -----------------

    fn simple_directive(metric: &str) -> MetricDirective {
        MetricDirective {
            namespace: "A".into(),
            dimension_sets: vec![vec![]],
            metrics: vec![MetricDefinition {
                name: metric.into(),
                unit: None,
                storage_resolution: None,
            }],
        }
    }

    #[test]
    fn builder_rejects_non_finite_scalar_metric() {
        let err = EmfBuilder::new(1)
            .metric_directive(simple_directive("x"))
            .metric_value("x", f64::NAN)
            .build()
            .unwrap_err();
        assert!(
            matches!(err, EmfError::NonFiniteMetricValue { ref name } if name == "x"),
            "got {err:?}"
        );
    }

    #[test]
    fn builder_rejects_non_finite_in_values_and_counts_arrays() {
        // Infinity inside a Values array.
        let err = EmfBuilder::new(1)
            .metric_directive(simple_directive("x"))
            .metric_values("x", vec![1.0, f64::INFINITY], None)
            .build()
            .unwrap_err();
        assert!(
            matches!(err, EmfError::NonFiniteMetricValue { ref name } if name == "x"),
            "got {err:?}"
        );
        // NaN inside a Counts array.
        let err = EmfBuilder::new(1)
            .metric_directive(simple_directive("x"))
            .metric_values("x", vec![1.0], Some(vec![f64::NAN]))
            .build()
            .unwrap_err();
        assert!(
            matches!(err, EmfError::NonFiniteMetricValue { ref name } if name == "x"),
            "got {err:?}"
        );
    }

    #[test]
    fn builder_non_finite_records_first_offender_and_propagates_to_serializers() {
        // No directive needed: the poison check runs before reference checks.
        let b = EmfBuilder::new(1)
            .metric_value("first", f64::NEG_INFINITY)
            .metric_value("second", f64::NAN);
        let err = b.build().unwrap_err();
        assert!(
            matches!(err, EmfError::NonFiniteMetricValue { ref name } if name == "first"),
            "got {err:?}"
        );
        assert!(b.to_string().is_err());
        assert!(b.to_vec().is_err());
    }

    #[test]
    fn builder_non_finite_rejection_is_sticky_across_overwrite() {
        // Overwriting the poisoned member with a finite value does not clear
        // the rejection (documented limitation): construct a fresh builder.
        let err = EmfBuilder::new(1)
            .metric_value("x", f64::NAN)
            .metric_value("x", 1.0)
            .build()
            .unwrap_err();
        assert!(
            matches!(err, EmfError::NonFiniteMetricValue { ref name } if name == "x"),
            "got {err:?}"
        );
    }

    // ---- Finding 3: build() round-trip contract (shape + reserved `_aws`) ---

    #[test]
    fn builder_rejects_null_metadata_referenced_as_metric() {
        // (a) member exists but has an invalid metric shape: an
        // existence-only check builds Ok, then parse() rejects the output —
        // violating build()'s round-trip contract.
        let err = EmfBuilder::new(1)
            .metric_directive(simple_directive("m"))
            .metadata("m", Value::Null)
            .build()
            .unwrap_err();
        assert!(
            matches!(err, EmfError::BadMetricValue { ref name } if name == "m"),
            "got {err:?}"
        );
    }

    #[test]
    fn builder_rejects_bad_dimension_shape() {
        let err = EmfBuilder::new(1)
            .metric_directive(MetricDirective {
                namespace: "A".into(),
                dimension_sets: vec![vec!["d".into()]],
                metrics: vec![],
            })
            .metadata("d", serde_json::json!(42))
            .build()
            .unwrap_err();
        assert!(
            matches!(err, EmfError::BadDimensionValue { ref name } if name == "d"),
            "got {err:?}"
        );
    }

    #[test]
    fn builder_rejects_counts_length_mismatch_via_metadata() {
        let err = EmfBuilder::new(1)
            .metric_directive(simple_directive("h"))
            .metadata("h", serde_json::json!({"Values": [1, 2], "Counts": [1]}))
            .build()
            .unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::CountsLengthMismatch { ref name, values: 2, counts: 1 } if name == "h"
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn builder_rejects_counts_length_mismatch_via_metric_values() {
        // Same hole through the first-class API: `metric_values` accepts a
        // counts array of the wrong length infallibly; build() must catch it
        // (pre-fix this built Ok and only parse() rejected the output).
        let err = EmfBuilder::new(1)
            .metric_directive(simple_directive("h"))
            .metric_values("h", vec![1.0], Some(vec![1.0, 2.0]))
            .build()
            .unwrap_err();
        assert!(
            matches!(
                err,
                EmfError::CountsLengthMismatch { ref name, values: 1, counts: 2 } if name == "h"
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn builder_accepts_valid_metric_supplied_via_metadata() {
        // Shape validation must not over-reject: a metadata-supplied member
        // with a valid metric shape still builds and round-trips.
        let bytes = EmfBuilder::new(1)
            .metric_directive(simple_directive("m"))
            .metadata("m", serde_json::json!([1.0, 2.0]))
            .to_vec()
            .unwrap();
        let doc = parse(&bytes).unwrap();
        assert_eq!(doc.samples()[0].values, vec![1.0, 2.0]);
    }

    #[test]
    fn builder_rejects_reserved_aws_member() {
        // (b) `.metadata("_aws", ...)` was silently overwritten by the real
        // metadata block at build time.
        let err = EmfBuilder::new(1)
            .metadata("_aws", serde_json::json!({"anything": 1}))
            .build()
            .unwrap_err();
        assert!(matches!(err, EmfError::ReservedMemberName), "got {err:?}");
    }

    #[test]
    fn builder_rejects_reserved_aws_member_via_any_setter() {
        for b in [
            EmfBuilder::new(1).dimension("_aws", "v"),
            EmfBuilder::new(1).metric_value("_aws", 1.0),
            EmfBuilder::new(1).metric_values("_aws", vec![1.0], None),
        ] {
            let err = b.build().unwrap_err();
            assert!(matches!(err, EmfError::ReservedMemberName), "got {err:?}");
        }
    }

    #[test]
    fn builder_directive_metric_named_aws_is_unset_or_reserved() {
        // A directive metric named `_aws` can never be satisfied: without a
        // member it's UnsetMember; supplying the member trips
        // ReservedMemberName. Either way it can no longer slip through and
        // vanish after parse() strips `_aws`.
        let err = EmfBuilder::new(1)
            .metric_directive(simple_directive("_aws"))
            .build()
            .unwrap_err();
        assert!(
            matches!(err, EmfError::UnsetMember { kind: "metric", ref name } if name == "_aws"),
            "got {err:?}"
        );
        let err = EmfBuilder::new(1)
            .metric_directive(simple_directive("_aws"))
            .metric_value("_aws", 1.0)
            .build()
            .unwrap_err();
        assert!(matches!(err, EmfError::ReservedMemberName), "got {err:?}");
    }
}
