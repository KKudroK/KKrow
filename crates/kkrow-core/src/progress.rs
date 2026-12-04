//! Optional, thread-safe analysis events. Engines never write to the terminal.
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone, Debug, Default, Serialize)]
pub struct Scope {
    pub node: Option<String>,
    pub pod: Option<String>,
    pub pod_uid: Option<String>,
    pub target_id: Option<String>,
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub runtime: Option<String>,
    pub runtime_version: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProgressEvent {
    pub id: u64,
    pub scope: Scope,
    pub engine: String,
    pub stage: String,
    pub status: String,
    pub elapsed_ms: f64,
}

type Sink = Arc<dyn Fn(ProgressEvent) + Send + Sync>;

#[derive(Clone, Default)]
pub struct Reporter {
    sink: Option<Sink>,
    ids: Arc<AtomicU64>,
    scope: Scope,
}

impl Reporter {
    pub fn new(sink: impl Fn(ProgressEvent) + Send + Sync + 'static) -> Self {
        Self {
            sink: Some(Arc::new(sink)),
            ..Self::default()
        }
    }

    pub fn for_node(&self, node: &str) -> Self {
        let mut next = self.clone();
        next.scope = Scope {
            node: Some(node.into()),
            ..Scope::default()
        };
        next
    }

    pub fn for_target(&self, target: &crate::elf_core::PodTarget) -> Self {
        let mut next = self.clone();
        next.scope.pod = target
            .pod_name
            .clone()
            .or_else(|| {
                (self.scope.target_id.as_deref() == Some(target.target_id.as_str()))
                    .then(|| self.scope.pod.clone())
                    .flatten()
            })
            .or_else(|| target.pod_uid.clone());
        next.scope.target_id = Some(target.target_id.clone());
        next.scope.pod_uid = target.pod_uid.clone();
        next.scope.pid = Some(target.host_pid);
        next.scope.process = target
            .executable
            .as_deref()
            .map(|path| path.rsplit('/').next().unwrap_or(path).to_string());
        next
    }

    /// A name observed for this exact Pod UID; does not alter analysis inputs.
    pub fn with_pod_name(&self, name: &str) -> Self {
        let mut next = self.clone();
        next.scope.pod = Some(name.into());
        next
    }

    pub fn with_runtime(&self, runtime: &str, version: Option<&str>) -> Self {
        let mut next = self.clone();
        next.scope.runtime = Some(runtime.into());
        next.scope.runtime_version = version.map(str::to_string);
        next
    }

    /// Declare a queued node/target without pretending that analysis has started.
    pub fn pending(&self, engine: &str, stage: &str) {
        if let Some(sink) = &self.sink {
            sink(ProgressEvent {
                id: self.ids.fetch_add(1, Ordering::Relaxed),
                scope: self.scope.clone(),
                engine: engine.into(),
                stage: stage.into(),
                status: "pending".into(),
                elapsed_ms: 0.0,
            });
        }
    }

    pub fn start(&self, engine: &str, stage: &str) -> Stage {
        let event = ProgressEvent {
            id: self.ids.fetch_add(1, Ordering::Relaxed),
            scope: self.scope.clone(),
            engine: engine.into(),
            stage: stage.into(),
            status: "running".into(),
            elapsed_ms: 0.0,
        };
        if let Some(sink) = &self.sink {
            sink(event.clone());
        }
        Stage {
            sink: self.sink.clone(),
            event,
            started: Instant::now(),
            finished: false,
        }
    }
}

/// Early return or unwinding is reported as aborted, never as completed work.
pub struct Stage {
    sink: Option<Sink>,
    event: ProgressEvent,
    started: Instant,
    finished: bool,
}

impl Stage {
    pub fn finish(mut self, status: &str) {
        self.emit(status);
    }
    fn emit(&mut self, status: &str) {
        self.finished = true;
        self.event.status = status.into();
        self.event.elapsed_ms = self.started.elapsed().as_secs_f64() * 1000.0;
        if let Some(sink) = &self.sink {
            sink(self.event.clone());
        }
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if !self.finished {
            self.emit("aborted");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn concurrent_scopes_and_abort_are_preserved() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let reporter = Reporter::new(move |event| sink.lock().unwrap().push(event));
        std::thread::scope(|s| {
            for name in ["node-a", "node-b"] {
                let scoped = reporter.for_node(name);
                s.spawn(move || scoped.start("kernel", "processes").finish("complete"));
            }
        });
        drop(reporter.start("input", "missing input"));
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 6);
        for name in ["node-a", "node-b"] {
            let pair: Vec<_> = events
                .iter()
                .filter(|e| e.scope.node.as_deref() == Some(name))
                .collect();
            assert_eq!(pair.len(), 2);
            assert_eq!(pair[0].id, pair[1].id);
            assert_eq!(pair[0].status, "running");
            assert_eq!(pair[1].status, "complete");
        }
        assert_eq!(events.last().unwrap().status, "aborted");
    }
}
