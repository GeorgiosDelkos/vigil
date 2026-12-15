//! A thin blocking HTTP client shared by every feed.

use std::io::Read as _;
use std::time::Duration;

use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::feeds::FeedError;

/// The largest response body accepted, in bytes, counted after gzip decoding. Arbitrary: well
/// above the biggest response the feeds request (an NVD page of 500 CVEs is a few MB, the KEV
/// catalog about 2 MB), and low enough that a misbehaving server cannot exhaust memory.
const BODY_LIMIT: u64 = 64 * 1024 * 1024;

/// How much of an error response's body goes into the error, in bytes. Arbitrary: enough for
/// NVD's and OSV's one-line explanations.
const DETAIL_LIMIT: u64 = 300;

/// How long one request may take, connect to last byte. Arbitrary, generous for a slow NVD.
const TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug)]
pub(crate) struct Http {
    agent: ureq::Agent,
}

impl Http {
    pub(crate) fn new() -> Self {
        // ureq never picks native TLS on its own, and with `native-tls-no-default` the roots
        // must be named: PlatformVerifier means the macOS trust store.
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::NativeTls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .build();
        // Redirects are not followed: ureq strips only `Authorization` and `Cookie` when it
        // follows one, so NVD's `apiKey` header would go to whatever host a 3xx names. No feed
        // endpoint redirects today; a 3xx becomes a `Status` error naming the URL to update.
        // Statuses are checked in `read`, so the error can carry the body's explanation.
        let config = ureq::Agent::config_builder()
            .user_agent(concat!("vigil/", env!("CARGO_PKG_VERSION")))
            .timeout_global(Some(TIMEOUT))
            .tls_config(tls)
            .max_redirects(0)
            .http_status_as_error(false)
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }

    /// GETs `url` with `query` and `headers` and returns the body.
    pub(crate) fn get(
        &self,
        url: &str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
    ) -> Result<String, FeedError> {
        let mut request = self.agent.get(url).query_pairs(query.iter().copied());
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let shown = with_query(url, query);
        read(&shown, request.call())
    }

    /// GETs `url` unless it is unchanged since the response `validators` came from: a 304
    /// answers [`Conditional::NotModified`], a 2xx the body with its own validators.
    pub(crate) fn get_conditional(
        &self,
        url: &str,
        validators: &Validators,
    ) -> Result<Conditional, FeedError> {
        let mut request = self.agent.get(url);
        if let Some(etag) = &validators.etag {
            request = request.header("if-none-match", etag);
        }
        if let Some(last_modified) = &validators.last_modified {
            request = request.header("if-modified-since", last_modified);
        }
        let response = request.call().map_err(|source| not_sent(url, source))?;
        if response.status() == 304 {
            return Ok(Conditional::NotModified);
        }
        let header = |name: &str| {
            let value = response.headers().get(name)?.to_str().ok()?;
            Some(value.to_owned())
        };
        let validators = Validators {
            etag: header("etag"),
            last_modified: header("last-modified"),
        };
        Ok(Conditional::Modified {
            body: read_body(url, response)?,
            validators,
        })
    }

    /// POSTs `body` as JSON to `url` and returns the response body.
    pub(crate) fn post_json(&self, url: &str, body: &impl Serialize) -> Result<String, FeedError> {
        let body = serde_json::to_string(body)
            .expect("request bodies are plain structs of strings, which always serialize");
        let response = self
            .agent
            .post(url)
            .header("content-type", "application/json")
            .send(body);
        read(url, response)
    }
}

/// What a server said identifies a response's content, to ask later whether it changed: its
/// `ETag` and `Last-Modified` headers, as sent.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Validators {
    pub(crate) etag: Option<String>,
    pub(crate) last_modified: Option<String>,
}

/// The answer to [`Http::get_conditional`].
#[derive(Debug)]
pub(crate) enum Conditional {
    /// 304: the content is the one the validators came from.
    NotModified,
    /// The content, new or changed, and its validators.
    Modified {
        body: String,
        validators: Validators,
    },
}

/// Parses `text`, a response from `url`, as JSON.
pub(crate) fn decode<T: DeserializeOwned>(url: &str, text: &str) -> Result<T, FeedError> {
    serde_json::from_str(text).map_err(|source| FeedError::Decode {
        url: url.to_owned(),
        source,
    })
}

/// Returns the body of a 2xx response. Reads at most `BODY_LIMIT` decoded bytes: ureq's own
/// limit counts bytes before gzip decoding, so a small compressed body could otherwise expand
/// without bound.
fn read(
    url: &str,
    response: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<String, FeedError> {
    read_body(url, response.map_err(|source| not_sent(url, source))?)
}

/// The error for a request to `url` that got no answer.
fn not_sent(url: &str, source: ureq::Error) -> FeedError {
    FeedError::Http {
        url: url.to_owned(),
        source: Box::new(source),
    }
}

/// [`read`] for a response that arrived.
fn read_body(
    url: &str,
    mut response: ureq::http::Response<ureq::Body>,
) -> Result<String, FeedError> {
    let status = response.status().as_u16();
    let reader = response.body_mut().with_config().reader();
    let body_err = |source| FeedError::Body {
        url: url.to_owned(),
        source,
    };

    if !(200..300).contains(&status) {
        let mut detail = Vec::new();
        // The detail is best effort: the status is the error, an unreadable body adds nothing.
        drop(reader.take(DETAIL_LIMIT).read_to_end(&mut detail));
        let detail = String::from_utf8_lossy(&detail)
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>()
            .trim()
            .to_owned();
        return Err(FeedError::Status {
            url: url.to_owned(),
            status,
            detail,
        });
    }

    let mut text = String::new();
    reader
        .take(BODY_LIMIT + 1)
        .read_to_string(&mut text)
        .map_err(body_err)?;
    if text.len() as u64 > BODY_LIMIT {
        return Err(FeedError::TooLarge {
            url: url.to_owned(),
            limit: BODY_LIMIT,
        });
    }
    Ok(text)
}

/// The URL as shown in errors. Query values are ids and dates; API keys go in headers.
fn with_query(url: &str, query: &[(&str, &str)]) -> String {
    let mut shown = url.to_owned();
    for (i, (name, value)) in query.iter().enumerate() {
        shown.push(if i == 0 { '?' } else { '&' });
        shown.push_str(&format!("{name}={value}"));
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feeds::test_server::TestServer;

    #[test]
    fn get_sends_query_and_headers() {
        let server = TestServer::start(|_| (200, "{}".to_owned()));
        let body = Http::new()
            .get(
                &format!("{}/x", server.url),
                &[("a", "1"), ("b", "c:d")],
                &[("apiKey", "secret")],
            )
            .unwrap();
        assert_eq!(body, "{}");

        let request = &server.requests()[0];
        assert_eq!(request.method, "GET");
        assert_eq!(request.target, "/x?a=1&b=c%3Ad");
        assert_eq!(request.header("apikey"), Some("secret"));
        assert!(request.header("user-agent").unwrap().starts_with("vigil/"));
    }

    #[test]
    fn post_sends_json() {
        let server = TestServer::start(|_| (200, "[]".to_owned()));
        Http::new()
            .post_json(&server.url, &serde_json::json!({"k": "v"}))
            .unwrap();

        let request = &server.requests()[0];
        assert_eq!(request.method, "POST");
        assert_eq!(request.body, r#"{"k":"v"}"#);
        assert_eq!(request.header("content-type"), Some("application/json"));
    }

    #[test]
    fn error_status_names_the_url_and_reason() {
        let reason = format!("Request forbidden by rate limit\n{}", "x".repeat(1000));
        let server = TestServer::start(move |_| (403, reason.clone()));
        let err = Http::new()
            .get(&server.url, &[("q", "1")], &[("apiKey", "secret")])
            .unwrap_err();
        let FeedError::Status {
            url,
            status,
            detail,
        } = &err
        else {
            panic!("expected a status error, got {err:?}");
        };
        assert_eq!(*url, format!("{}?q=1", server.url));
        assert_eq!(*status, 403);
        assert!(
            detail.starts_with("Request forbidden by rate limit x"),
            "{detail}"
        );
        assert_eq!(detail.len() as u64, DETAIL_LIMIT);
        assert!(
            err.to_string().contains("answered 403: Request forbidden"),
            "{err}"
        );
        assert!(!err.to_string().contains("secret"));
    }

    /// Following a redirect would send NVD's `apiKey` header to the host it names.
    #[test]
    fn redirects_are_errors_and_not_followed() {
        let elsewhere = TestServer::start(|_| (200, "{}".to_owned()));
        let target = elsewhere.url.clone();
        let server = TestServer::start_raw(move |_| {
            (
                302,
                vec![("location".to_owned(), target.clone())],
                Vec::new(),
            )
        });
        let err = Http::new()
            .get(&server.url, &[], &[("apiKey", "secret")])
            .unwrap_err();
        assert!(
            matches!(err, FeedError::Status { status: 302, .. }),
            "{err:?}"
        );
        assert_eq!(err.to_string(), format!("{} answered 302", server.url));
        assert!(elsewhere.requests().is_empty());
    }

    /// A server that promises 100 bytes, sends 10 and hangs up.
    #[test]
    fn truncated_body_is_a_body_error() {
        use std::io::Read as _;
        use std::io::Write as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).unwrap();
            let head = "HTTP/1.1 200 OK\r\ncontent-length: 100\r\nconnection: close\r\n\r\n";
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(b"0123456789").unwrap();
        });

        let err = Http::new().get(&url, &[], &[]).unwrap_err();
        assert!(matches!(err, FeedError::Body { .. }), "{err:?}");
    }

    /// A gzip body of `len` spaces: tiny on the wire, `len` bytes once decoded.
    fn gzip_spaces(len: u64) -> Vec<u8> {
        use std::io::Write as _;

        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let chunk = vec![b' '; 1024 * 1024];
        let mut left = len;
        while left > 0 {
            let n = left.min(chunk.len() as u64);
            encoder
                .write_all(&chunk[..usize::try_from(n).unwrap()])
                .unwrap();
            left -= n;
        }
        let body = encoder.finish().unwrap();
        assert!(
            (body.len() as u64) < len / 100 + 1024,
            "the test body must be small"
        );
        body
    }

    fn gzip_server(body: Vec<u8>) -> TestServer {
        TestServer::start_raw(move |_| {
            let headers = vec![("content-encoding".to_owned(), "gzip".to_owned())];
            (200, headers, body.clone())
        })
    }

    /// ureq's own limit counts compressed bytes; the decoded body must be capped too.
    #[test]
    fn decoded_size_is_capped() {
        let server = gzip_server(gzip_spaces(BODY_LIMIT + 1));
        let err = Http::new().get(&server.url, &[], &[]).unwrap_err();
        assert!(matches!(err, FeedError::TooLarge { .. }), "{err:?}");

        let server = gzip_server(gzip_spaces(BODY_LIMIT));
        let body = Http::new().get(&server.url, &[], &[]).unwrap();
        assert_eq!(
            body.len() as u64,
            BODY_LIMIT,
            "a body of exactly the limit is accepted"
        );
    }

    /// Responses of a few MB, like the KEV catalog and NVD pages, must fit under the limit.
    #[test]
    fn reads_multi_megabyte_bodies() {
        let big = "x".repeat(2 * 1024 * 1024);
        let expected = big.clone();
        let server = TestServer::start(move |_| (200, big.clone()));
        let body = Http::new().get(&server.url, &[], &[]).unwrap();
        assert_eq!(body.len(), expected.len());
    }

    #[test]
    fn decode_names_the_url() {
        let err = decode::<Vec<u8>>("https://x", "not json").unwrap_err();
        assert!(matches!(err, FeedError::Decode { ref url, .. } if url == "https://x"));
    }
}
