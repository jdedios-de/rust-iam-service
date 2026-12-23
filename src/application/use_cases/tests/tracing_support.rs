use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex},
};

use tracing::{
    Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{
    layer::{Context, Layer},
    prelude::*,
    registry::LookupSpan,
};

#[derive(Clone, Debug)]
pub struct CapturedSpan {
    pub name: String,
    pub fields: HashMap<String, String>,
}

#[derive(Clone)]
struct CaptureLayer {
    spans: Arc<Mutex<HashMap<u64, CapturedSpan>>>,
}

struct FieldVisitor<'a>(&'a mut HashMap<String, String>);

impl Visit for FieldVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }
}

impl<S> Layer<S> for CaptureLayer
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
{
    fn on_new_span(
        &self,
        attributes: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        _context: Context<'_, S>,
    ) {
        let mut fields = HashMap::new();
        attributes.record(&mut FieldVisitor(&mut fields));

        self.spans.lock().expect("span capture lock").insert(
            id.clone().into_u64(),
            CapturedSpan {
                name: attributes.metadata().name().to_owned(),
                fields,
            },
        );
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        _context: Context<'_, S>,
    ) {
        let mut spans = self.spans.lock().expect("span capture lock");
        if let Some(span) = spans.get_mut(&id.clone().into_u64()) {
            values.record(&mut FieldVisitor(&mut span.fields));
        }
    }
}

pub async fn capture_spans<F>(future: F) -> (F::Output, Vec<CapturedSpan>)
where
    F: Future,
{
    // Each test installs a thread-local dispatcher, but tracing callsite interest is
    // shared process-wide. Serialize captures so parallel tests cannot race while
    // installing and using their independent subscribers.
    static CAPTURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _capture_guard = CAPTURE_LOCK.lock().await;

    let spans = Arc::new(Mutex::new(HashMap::new()));
    let subscriber = tracing_subscriber::registry().with(CaptureLayer {
        spans: Arc::clone(&spans),
    });
    let dispatch = tracing::Dispatch::new(subscriber);
    let mut future = std::pin::pin!(future);

    let output = std::future::poll_fn(|cx| {
        tracing::dispatcher::with_default(&dispatch, || future.as_mut().poll(cx))
    })
    .await;

    let captured = spans
        .lock()
        .expect("span capture lock")
        .values()
        .cloned()
        .collect();
    (output, captured)
}

pub fn assert_span_outcome(spans: &[CapturedSpan], name: &str, outcome: &str) {
    let span = spans
        .iter()
        .find(|span| span.name == name)
        .unwrap_or_else(|| panic!("Expected span '{name}' to be captured"));

    assert_eq!(
        span.fields.get("outcome").map(String::as_str),
        Some(outcome),
        "Unexpected outcome for span '{name}'"
    );
}
