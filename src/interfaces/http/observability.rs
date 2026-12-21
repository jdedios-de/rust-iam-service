use std::collections::HashMap;

use opentelemetry::{
    Context,
    propagation::{Extractor, Injector},
    trace::TraceContextExt,
};
use rocket::{
    Data, Request, Response,
    fairing::{Fairing, Info, Kind},
    http::Header,
    request::{FromRequest, Outcome},
};
use tracing_opentelemetry::OpenTelemetrySpanExt;
use uuid::Uuid;

#[derive(Clone, Debug)]
struct RequestTraceContext {
    request_id: String,
    otel_context: Context,
    span: tracing::Span,
}

#[derive(Debug)]
struct HeaderExtractor {
    traceparent: Option<String>,
    tracestate: Option<String>,
}

impl Extractor for HeaderExtractor {
    fn get(&self, key: &str) -> Option<&str> {
        match key {
            "traceparent" => self.traceparent.as_deref(),
            "tracestate" => self.tracestate.as_deref(),
            _ => None,
        }
    }

    fn keys(&self) -> Vec<&str> {
        vec!["traceparent", "tracestate"]
    }
}

#[derive(Default)]
struct HeaderInjector {
    headers: HashMap<String, String>,
}

impl Injector for HeaderInjector {
    fn set(&mut self, key: &str, value: String) {
        self.headers.insert(key.to_ascii_lowercase(), value);
    }
}

pub struct ObservabilityFairing;

pub struct RequestTraceSpan {
    pub(crate) span: tracing::Span,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for RequestTraceSpan {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(Self {
            span: ObservabilityFairing::context(request).span,
        })
    }
}

impl ObservabilityFairing {
    fn context(request: &Request<'_>) -> RequestTraceContext {
        request
            .local_cache(|| {
                let request_id = request
                    .headers()
                    .get_one("x-request-id")
                    .filter(|value| {
                        !value.is_empty()
                            && value.len() <= 128
                            && value
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
                    })
                    .map(str::to_owned)
                    .unwrap_or_else(|| Uuid::new_v4().to_string());

                let traceparent = request
                    .headers()
                    .get_one("traceparent")
                    .filter(|value| valid_traceparent(value))
                    .map(str::to_owned);
                let tracestate = request.headers().get_one("tracestate").map(str::to_owned);
                let extractor = HeaderExtractor {
                    traceparent,
                    tracestate,
                };
                let otel_context = opentelemetry::global::get_text_map_propagator(|propagator| {
                    propagator.extract(&extractor)
                });

                context.span.record("http.status_code", response.status().code);

        let mut injector = HeaderInjector::default();
        opentelemetry::global::get_text_map_propagator(|propagator| {
            propagator.inject_context(&context.span.context(), &mut injector);
        });

        if let Some(traceparent) = injector.headers.get("traceparent") {
            response.set_header(Header::new("traceparent", traceparent.clone()));
        }
        if let Some(tracestate) = injector.headers.get("tracestate") {
            response.set_header(Header::new("tracestate", tracestate.clone()));
        }

        tracing::info!(
            parent: &context.span,
            request_id = %context.request_id,
            http.status_code = response.status().code,
            "request completed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{HeaderExtractor, HeaderInjector, valid_traceparent};
    use opentelemetry::{propagation::TextMapPropagator, trace::TraceContextExt};
    use opentelemetry_sdk::propagation::TraceContextPropagator;

    #[test]
    fn accepts_valid_w3c_traceparent() {
        assert!(valid_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        ));
    }

    #[test]
    fn rejects_invalid_or_zero_identifiers() {
        assert!(!valid_traceparent(
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
        ));
        assert!(!valid_traceparent("not-a-traceparent"));
        assert!(!valid_traceparent(
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        ));
    }

    #[test]
    fn extracts_incoming_w3c_trace_context() {
        let propagator = TraceContextPropagator::new();
        let extractor = HeaderExtractor {
            traceparent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned()),
            tracestate: Some("vendor=value".to_owned()),
        };

        let context = propagator.extract(&extractor);
        let span = context.span();
        let span_context = span.span_context();

        assert!(span_context.is_valid());
        assert_eq!(
            span_context.trace_id().to_string(),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(span_context.span_id().to_string(), "00f067aa0ba902b7");
        assert_eq!(span_context.trace_state().header(), "vendor=value");
    }

    #[test]
    fn injects_trace_context_from_an_extracted_context() {
        let propagator = TraceContextPropagator::new();
        let extractor = HeaderExtractor {
            traceparent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned()),
            tracestate: Some("vendor=value".to_owned()),
        };
        let context = propagator.extract(&extractor);
        let mut injector = HeaderInjector::default();

        propagator.inject_context(&context, &mut injector);

        assert_eq!(
            injector.headers.get("traceparent").map(String::as_str),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        );
        assert_eq!(
            injector.headers.get("tracestate").map(String::as_str),
            Some("vendor=value")
        );
    }
}
