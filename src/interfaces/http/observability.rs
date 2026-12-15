use rocket::{
    Data, Request, Response,
    fairing::{Fairing, Info, Kind},
    http::Header,
};
use uuid::Uuid;

/// Validated W3C Trace Context attached to one inbound HTTP request.
#[derive(Clone, Debug)]
struct RequestTraceContext {
    request_id: String,
    traceparent: String,
    trace_id: String,
}

pub struct ObservabilityFairing;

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

                let incoming = request.headers().get_one("traceparent");
                let traceparent = incoming
                    .filter(|value| valid_traceparent(value))
                    .map(str::to_owned);

                let traceparent = traceparent.unwrap_or_else(|| {
                    let trace_id = Uuid::new_v4().simple().to_string();
                    let span_id = Uuid::new_v4().simple().to_string()[..16].to_owned();
                    format!("00-{trace_id}-{span_id}-01")
                });
                let trace_id = traceparent[3..35].to_owned();

                RequestTraceContext {
                    request_id,
                    traceparent,
                    trace_id,
                }
            })
            .clone()
    }
}

fn valid_traceparent(value: &str) -> bool {
    if value.len() != 55 || !value.is_ascii() {
        return false;
    }

    let bytes = value.as_bytes();
    if &bytes[2..3] != b"-" || &bytes[35..36] != b"-" || &bytes[52..53] != b"-" {
        return false;
    }

    let version = &value[0..2];
    let trace_id = &value[3..35];
    let span_id = &value[36..52];
    let flags = &value[53..55];

    version != "ff"
        && trace_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        && span_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        && flags.bytes().all(|byte| byte.is_ascii_hexdigit())
        && trace_id.bytes().any(|byte| byte != b'0')
        && span_id.bytes().any(|byte| byte != b'0')
}

#[rocket::async_trait]
impl Fairing for ObservabilityFairing {
    fn info(&self) -> Info {
        Info {
            name: "Request correlation and W3C trace context",
            kind: Kind::Request | Kind::Response,
        }
    }

    async fn on_request(&self, request: &mut Request<'_>, _data: &mut Data<'_>) {
        let context = Self::context(request);
        tracing::debug!(
            request_id = %context.request_id,
            trace_id = %context.trace_id,
            "request received"
        );
    }

    async fn on_response<'r>(&self, request: &'r Request<'_>, response: &mut Response<'r>) {
        let context = Self::context(request);
        response.set_header(Header::new("x-request-id", context.request_id.clone()));
        response.set_header(Header::new("traceparent", context.traceparent.clone()));

        let span = tracing::info_span!(
            "http.request",
            request_id = %context.request_id,
            trace_id = %context.trace_id,
            http.method = %request.method(),
            http.route = %request.uri(),
            http.status_code = response.status().code
        );
        let _entered = span.enter();
        tracing::info!("request completed");
    }
}

#[cfg(test)]
mod tests {
    use super::valid_traceparent;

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
}
