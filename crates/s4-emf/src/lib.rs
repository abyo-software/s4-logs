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
//! input.** Use [`EmfDocument::samples_bounded`] instead: it computes a
//! length-only pre-estimate and returns [`EmfError::ExpansionTooLarge`] *before*
//! allocating if either the sample-count or value-element bound is exceeded.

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
        /// Estimated total value-array element count across all samples
        /// (Σ directive Σ metric `member-value-length × dimension_sets.len()`),
        /// saturating.
        values: usize,
        /// The caller-supplied sample-count cap.
        max_samples: usize,
        /// The caller-supplied value-element cap.
        max_values: usize,
    },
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
    for directive in &aws.cloud_watch_metrics {
        for metric in &directive.metrics {
            let value = map
                .get(&metric.name)
                .ok_or_else(|| EmfError::MissingMember {
                    kind: "metric",
                    name: metric.name.clone(),
                })?;
            // Validate shape eagerly so `parse` is strict, not lazy.
            metric_values(&metric.name, value)?;
        }
        for set in &directive.dimension_sets {
            for key in set {
                let value = map.get(key).ok_or_else(|| EmfError::MissingMember {
                    kind: "dimension",
                    name: key.clone(),
                })?;
                dimension_value(key, value)?;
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
fn dimension_value(name: &str, value: &Value) -> Result<String, EmfError> {
    match value {
        Value::String(s) => Ok(s.clone()),
        _ => Err(EmfError::BadDimensionValue {
            name: name.to_string(),
        }),
    }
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
    /// samples, holding `Σ directive Σ metric (value-array-length ×
    /// dimension_sets.len())` `f64`s in total. Both factors are fully
    /// attacker-controlled by the EMF body, so a small document can amplify into
    /// hundreds of GiB of allocation before this method returns.
    ///
    /// Call this only on input you have already bounded. For untrusted or
    /// unbounded input use [`EmfDocument::samples_bounded`], which rejects an
    /// over-large expansion via a length-only pre-estimate before allocating.
    #[must_use]
    pub fn samples(&self) -> Vec<EmfSample> {
        let mut out = Vec::new();
        for directive in &self.directives {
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
    /// is the total `f64` element count across every sample's `values` array
    /// (`Σ directive Σ metric member-value-length × dimension_sets.len()`).
    ///
    /// The per-metric value length is read from the member shape without
    /// cloning the arrays, so this is cheap regardless of how large the
    /// expansion would be. A metric whose member is absent or malformed (which
    /// [`parse`] rejects, but a hand-built [`EmfDocument`] could contain) is
    /// treated as having zero values, matching `samples`'s empty-fallback.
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
                    .map_or(0, metric_value_len);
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
    /// - `max_values` caps the total `f64` element count across every sample's
    ///   `values` array
    ///   (`Σ directive Σ metric member-value-length × dimension_sets.len()`).
    ///
    /// When the estimate is within both bounds the result is **identical** to
    /// [`EmfDocument::samples`] for a valid document. The estimate uses
    /// saturating arithmetic, so an adversarial body is rejected rather than
    /// wrapping past the cap.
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
}

/// Length of a metric member's value array, without cloning it.
///
/// Mirrors the shapes accepted by [`metric_values`]: a scalar number counts as
/// length 1, a plain array as its length, and the histogram object form
/// (`{ "Values": [...], .. }`) as its `Values` length. Anything else (which
/// [`parse`] rejects) counts as 0, matching `samples`'s empty-fallback so the
/// estimate never under-counts a document that `samples` would actually expand.
fn metric_value_len(value: &Value) -> usize {
    match value {
        Value::Number(_) => 1,
        Value::Array(items) => items.len(),
        Value::Object(obj) => match obj.get("Values") {
            Some(Value::Array(items)) => items.len(),
            _ => 0,
        },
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
}

impl EmfBuilder {
    /// Start a new builder at the given epoch-milliseconds timestamp.
    #[must_use]
    pub fn new(timestamp_ms: i64) -> Self {
        Self {
            timestamp: timestamp_ms,
            directives: Vec::new(),
            members: Map::new(),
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
    #[must_use]
    pub fn metric_value(mut self, name: impl Into<String>, value: f64) -> Self {
        self.members.insert(name.into(), json_number(value));
        self
    }

    /// Set an array-valued metric, with an optional parallel `Counts` array
    /// (the high-cardinality histogram form). When `counts` is supplied, the
    /// member is emitted as `{ "Values": [...], "Counts": [...] }`; otherwise
    /// as a plain array.
    #[must_use]
    pub fn metric_values(
        mut self,
        name: impl Into<String>,
        values: Vec<f64>,
        counts: Option<Vec<f64>>,
    ) -> Self {
        let name = name.into();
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
    #[must_use]
    pub fn metadata(mut self, key: impl Into<String>, value: Value) -> Self {
        self.members.insert(key.into(), value);
        self
    }

    /// Build the EMF document as a [`serde_json::Value`].
    ///
    /// # Errors
    ///
    /// Returns [`EmfError::UnsetMember`] if a directive references a metric or
    /// dimension that was never supplied, so a built document is always a valid
    /// EMF document that round-trips through [`parse`].
    pub fn build(&self) -> Result<Value, EmfError> {
        for directive in &self.directives {
            for metric in &directive.metrics {
                if !self.members.contains_key(&metric.name) {
                    return Err(EmfError::UnsetMember {
                        kind: "metric",
                        name: metric.name.clone(),
                    });
                }
            }
            for set in &directive.dimension_sets {
                for key in set {
                    if !self.members.contains_key(key) {
                        return Err(EmfError::UnsetMember {
                            kind: "dimension",
                            name: key.clone(),
                        });
                    }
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
        let dimension_sets: Vec<Vec<String>> = std::iter::repeat_n(vec!["d".to_string()], 1_000)
            .collect();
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
        let dimension_sets: Vec<Vec<String>> = std::iter::repeat_n(vec!["d".to_string()], 5_000)
            .collect();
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
        assert_eq!(
            doc.samples_bounded(samples, values).unwrap(),
            doc.samples()
        );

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
    fn expansion_estimate_uses_saturating_arithmetic() {
        // A scalar metric declared across usize::MAX dimension sets is not
        // physically constructible, but we can still exercise the saturating
        // path by checking the estimate does not panic / wrap for a large but
        // buildable fan-out, and that the over-large doc is always rejected.
        let big_values: Vec<f64> = (0..2_000).map(f64::from).collect();
        let dimension_sets: Vec<Vec<String>> = std::iter::repeat_n(vec!["d".to_string()], 2_000)
            .collect();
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
}
