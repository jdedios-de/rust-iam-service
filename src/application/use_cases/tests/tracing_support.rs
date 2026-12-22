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

#[derive(Debug)]
struct SpanData {
    name: String,
    fields: HashMap<String, String>,
}

#[derive(Clone)]
struct CaptureLayer {
    spans: Arc<Mutex<Vec<CapturedSpan>>>,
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
        context: Context<'_, S>,
    ) {
        let mut data = SpanData {
            name: attributes.metadata().name().to_owned(),
            fields: HashMap::new(),
        };
        attributes.record(&mut FieldVisitor(&mut data.fields));

        if let Some(span) = context.span(id) {
            span.extensions_mut().insert(data);
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        context: Context<'_, S>,
    ) {
        if let Some(span) = context.span(id) {
            let mut extensions = span.extensions_mut();
            if let Some(data) = extensions.get_mut::<SpanData>() {
                values.record(&mut FieldVisitor(&mut data.fields));
            }
        }
    }

    fn on_close(&self, id: tracing::span::Id, context: Context<'_, S>) {
        if let Some(span) = context.span(&id) {
            let extensions = span.extensions();
            if let Some(data) = extensions.get::<SpanData>() {
                self.spans
                    .lock()
                    .expect("span capture lock")
                    .push(CapturedSpan {
                        name: data.name.clone(),
                        fields: data.fields.clone(),
                    });
            }
        }
    }
}

pub async fn capture_spans<F>(future: F) -> (F::Output, Vec<CapturedSpan>)
where
    F: Future,
{
    let spans = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(CaptureLayer {
        spans: Arc::clone(&spans),
    });
    let dispatch = tracing::Dispatch::new(subscriber);
    let mut future = std::pin::pin!(future);

    let output = std::future::poll_fn(|cx| {
        tracing::dispatcher::with_default(&dispatch, || future.as_mut().poll(cx))
    })
    .await;

    let captured = spans.lock().expect("span capture lock").clone();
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
