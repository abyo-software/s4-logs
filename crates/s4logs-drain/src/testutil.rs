//! Test-only scripted [`CwSource`] mock: deterministic paging, throttling
//! injection, retention-call recording, multi-group listing.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::cw::{CwError, CwEvent, CwEventPage, CwSource, LogGroupInfo};

pub(crate) fn event(timestamp: i64, message: &str) -> CwEvent {
    event_in_stream(timestamp, "app/i-0abc", message)
}

pub(crate) fn event_in_stream(timestamp: i64, stream: &str, message: &str) -> CwEvent {
    CwEvent {
        timestamp,
        message: message.to_owned(),
        log_stream_name: stream.to_owned(),
        ingestion_time: Some(timestamp + 250),
        event_id: Some(format!("evt-{stream}-{timestamp}")),
    }
}

pub(crate) struct MockCw {
    /// Global event pool; `filter_log_events` selects by timestamp range.
    /// Overridden per group by [`Self::group_events`] when an entry exists.
    pub events: Vec<CwEvent>,
    /// Per-log-group event pools for multi-group tests.
    pub group_events: HashMap<String, Vec<CwEvent>>,
    /// Events per FilterLogEvents page.
    pub page_size: usize,
    /// While > 0, each `filter_log_events` call decrements and fails with
    /// [`CwError::Throttled`] (post-backoff-exhaustion shape, as the real
    /// `AwsCwSource` would surface it).
    pub throttle_remaining: Arc<AtomicU32>,
    /// Log groups whose `filter_log_events` always fails (per-group failure
    /// injection for multi-group drains).
    pub fail_filter_groups: HashSet<String>,
    pub filter_calls: Arc<AtomicU32>,
    /// `(log_group, start_ms, end_ms_exclusive)` per `filter_log_events`
    /// call (recorded before failure injection — attempts count too).
    pub filter_ranges: Mutex<Vec<(String, i64, i64)>>,
    /// `(log_group, retention_days)` per `put_retention_policy` call.
    pub retention_calls: Mutex<Vec<(String, i32)>>,
    /// Fallback `describe_log_group` answer when the name is not in
    /// [`Self::groups`].
    pub info: LogGroupInfo,
    /// `(name, info)` pool served by `list_log_groups` / `describe_log_group`.
    pub groups: Vec<(String, LogGroupInfo)>,
    /// `prefix_hint` per `list_log_groups` call.
    pub list_hints: Mutex<Vec<Option<String>>>,
    /// Misbehave: ignore the requested range (tests the drain's defensive
    /// out-of-window drop).
    pub ignore_range_filter: bool,
    /// Scripted `list_log_streams` answer. When empty, the distinct stream
    /// names of the group's event pool are derived instead (sorted).
    pub stream_names: Vec<String>,
    /// `(log_group, prefix_hint)` per `list_log_streams` call.
    pub list_stream_calls: Mutex<Vec<(String, Option<String>)>>,
}

impl Default for MockCw {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            group_events: HashMap::new(),
            page_size: 5,
            throttle_remaining: Arc::new(AtomicU32::new(0)),
            fail_filter_groups: HashSet::new(),
            filter_calls: Arc::new(AtomicU32::new(0)),
            filter_ranges: Mutex::new(Vec::new()),
            retention_calls: Mutex::new(Vec::new()),
            info: LogGroupInfo {
                retention_days: None,
                stored_bytes: None,
                creation_time_ms: 0,
            },
            groups: Vec::new(),
            list_hints: Mutex::new(Vec::new()),
            ignore_range_filter: false,
            stream_names: Vec::new(),
            list_stream_calls: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl CwSource for MockCw {
    // `fetch_update` is deprecated (renamed `try_update`) in Rust 1.100; `try_update` is newer than the 1.94.1 MSRV.
    #[allow(deprecated)]
    async fn filter_log_events(
        &self,
        log_group: &str,
        start_ms: i64,
        end_ms_exclusive: i64,
        next_token: Option<&str>,
        streams: Option<&[String]>,
    ) -> Result<CwEventPage, CwError> {
        self.filter_calls.fetch_add(1, Ordering::SeqCst);
        self.filter_ranges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((log_group.to_owned(), start_ms, end_ms_exclusive));
        if self.fail_filter_groups.contains(log_group) {
            return Err(CwError::Api {
                op: "FilterLogEvents",
                log_group: log_group.to_owned(),
                message: "injected per-group failure".to_owned(),
            });
        }
        if self
            .throttle_remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
            .is_ok()
        {
            return Err(CwError::Throttled {
                op: "FilterLogEvents",
                log_group: log_group.to_owned(),
                attempts: 8,
                message: "injected throttle".to_owned(),
            });
        }
        let pool = self.group_events.get(log_group).unwrap_or(&self.events);
        let in_range: Vec<CwEvent> = pool
            .iter()
            .filter(|e| {
                self.ignore_range_filter
                    || (e.timestamp >= start_ms && e.timestamp < end_ms_exclusive)
            })
            .filter(|e| streams.is_none_or(|s| s.contains(&e.log_stream_name)))
            .cloned()
            .collect();
        let offset: usize = next_token.map(|t| t.parse().unwrap_or(0)).unwrap_or(0);
        let page: Vec<CwEvent> = in_range
            .iter()
            .skip(offset)
            .take(self.page_size)
            .cloned()
            .collect();
        let next = offset + self.page_size;
        Ok(CwEventPage {
            events: page,
            next_token: (next < in_range.len()).then(|| next.to_string()),
        })
    }

    async fn describe_log_group(&self, log_group: &str) -> Result<LogGroupInfo, CwError> {
        Ok(self
            .groups
            .iter()
            .find(|(n, _)| n == log_group)
            .map(|(_, i)| i.clone())
            .unwrap_or_else(|| self.info.clone()))
    }

    async fn list_log_streams(
        &self,
        log_group: &str,
        prefix_hint: Option<&str>,
    ) -> Result<Vec<String>, CwError> {
        self.list_stream_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((log_group.to_owned(), prefix_hint.map(str::to_owned)));
        let mut names: Vec<String> = if self.stream_names.is_empty() {
            let pool = self.group_events.get(log_group).unwrap_or(&self.events);
            let mut set: Vec<String> = pool.iter().map(|e| e.log_stream_name.clone()).collect();
            set.sort();
            set.dedup();
            set
        } else {
            self.stream_names.clone()
        };
        names.retain(|n| prefix_hint.is_none_or(|p| n.starts_with(p)));
        Ok(names)
    }

    async fn list_log_groups(
        &self,
        prefix_hint: Option<&str>,
    ) -> Result<Vec<(String, LogGroupInfo)>, CwError> {
        self.list_hints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(prefix_hint.map(str::to_owned));
        Ok(self
            .groups
            .iter()
            .filter(|(n, _)| prefix_hint.is_none_or(|p| n.starts_with(p)))
            .cloned()
            .collect())
    }

    async fn put_retention_policy(
        &self,
        log_group: &str,
        retention_days: i32,
    ) -> Result<(), CwError> {
        self.retention_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((log_group.to_owned(), retention_days));
        Ok(())
    }
}
