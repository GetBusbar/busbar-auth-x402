// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Runnable loopback HTTP 402 resource server (and optional mock x402 v2 facilitator) for
//! third-party `atsp-protocol/x402-conformance` runs.
//!
//! Environment variables:
//! - `X402_LISTEN_ADDR` (default: `127.0.0.1:4020`): bind address for the paid resource server
//!   (may use port `0` for OS-assigned ephemeral binding).
//! - `X402_FACILITATOR_URL`: external facilitator base URL (default: `http://127.0.0.1:4021`).
//! - `X402_MOCK_FACILITATOR_ADDR` (optional): when set (e.g. `127.0.0.1:0` or `127.0.0.1:4021`),
//!   binds synchronously before accepting and serves a conformant x402 v2 loopback facilitator
//!   (`GET /supported`, `POST /v2/x402/verify`, `POST /v2/x402/settle`).
//!
//! After all sockets bind, prints one flushed JSON line to stdout:
//! `{"resource_port":<u16>,"facilitator_port":<u16|null>}`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use busbar_auth_x402::resource::{
    DEFAULT_REPLAY_TTL_S, FacilitatorClient, FacilitatorError, HttpRequest, HttpResponse,
    MemoryReplayStore, ResourceServer,
};
use busbar_auth_x402::settings::{CorsSettings, RoutePolicy, Settings};
use busbar_auth_x402::wire::{
    FacilitatorRequest, HEADER_PAYMENT_SIGNATURE, PaymentRequirements, ResourceInfo,
    SettleResponse, SupportedKind, SupportedResponse, VerifyResponse, X402_VERSION,
};
use busbar_plugin_sdk::json::{self, Value};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const BASE_SEPOLIA: &str = "eip155:84532";
const BASE_SEPOLIA_USDC: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const DEMO_PAY_TO: &str = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C";
const DEMO_SIGNER: &str = "0x1111111111111111111111111111111111111111";
const FACILITATOR_TIMEOUT: Duration = Duration::from_secs(10);
const CONN_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_CONNS: usize = 256;

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct HttpFacilitator {
    verify_url: String,
    settle_url: String,
}

impl HttpFacilitator {
    async fn post_json(&self, url: &str, body: Vec<u8>) -> Result<Vec<u8>, FacilitatorError> {
        let rest = url
            .strip_prefix("http://")
            .ok_or(FacilitatorError::Protocol(
                "only loopback http:// supported",
            ))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        tokio::time::timeout(FACILITATOR_TIMEOUT, async move {
            let stream = TcpStream::connect(authority)
                .await
                .map_err(|_| FacilitatorError::Unavailable("connect failed"))?;
            let io = TokioIo(stream);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|_| FacilitatorError::Unavailable("handshake failed"))?;
            let _conn_guard = AbortOnDrop(tokio::spawn(async move {
                let _ = conn.await;
            }));

            let req = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("host", authority)
                .header("connection", "close")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .body(Full::new(Bytes::from(body)))
                .map_err(|_| FacilitatorError::Protocol("bad request"))?;

            let resp = sender
                .send_request(req)
                .await
                .map_err(|_| FacilitatorError::Unavailable("send failed"))?;
            if resp.status() != StatusCode::OK {
                return Err(FacilitatorError::Protocol("non-200 facilitator response"));
            }
            let collected = Limited::new(resp.into_body(), MAX_HTTP_BODY_BYTES)
                .collect()
                .await
                .map_err(|err| {
                    if err.is::<LengthLimitError>() {
                        FacilitatorError::Protocol("facilitator response exceeded size limit")
                    } else {
                        FacilitatorError::Unavailable("body read failed")
                    }
                })?;
            Ok(collected.to_bytes().to_vec())
        })
        .await
        .map_err(|_| FacilitatorError::Unavailable("facilitator timeout"))?
    }
}

impl FacilitatorClient for HttpFacilitator {
    async fn verify(&self, req: FacilitatorRequest) -> Result<VerifyResponse, FacilitatorError> {
        let body = json::to_vec(&req).map_err(|_| FacilitatorError::Protocol("encode failed"))?;
        let raw = self.post_json(&self.verify_url, body).await?;
        json::parse(&raw).map_err(|_| FacilitatorError::Protocol("invalid VerifyResponse"))
    }

    async fn settle(&self, req: FacilitatorRequest) -> Result<SettleResponse, FacilitatorError> {
        let body = json::to_vec(&req).map_err(|_| FacilitatorError::Protocol("encode failed"))?;
        let raw = self.post_json(&self.settle_url, body).await?;
        json::parse(&raw).map_err(|_| FacilitatorError::Protocol("invalid SettleResponse"))
    }
}

struct TokioIo(TcpStream);

impl hyper::rt::Read for TokioIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let mut tmp = [0u8; 4096];
        let want = tmp.len().min(buf.remaining());
        let mut read_buf = tokio::io::ReadBuf::new(&mut tmp[..want]);
        match std::pin::Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => {
                buf.put_slice(read_buf.filled());
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl hyper::rt::Write for TokioIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn run_mock_facilitator(listener: TcpListener) {
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("mock facilitator accept error: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(|req: Request<Incoming>| async move {
                let path = req.uri().path().to_owned();
                let method = req.method().clone();
                if method == Method::GET && (path == "/supported" || path.ends_with("/supported")) {
                    let mut signers = BTreeMap::new();
                    signers.insert("eip155:*".to_owned(), vec![DEMO_SIGNER.to_owned()]);
                    let supported = SupportedResponse {
                        kinds: vec![SupportedKind {
                            x402_version: X402_VERSION,
                            scheme: "exact".to_owned(),
                            network: BASE_SEPOLIA.to_owned(),
                            extra: None,
                        }],
                        extensions: vec!["payment-identifier".to_owned()],
                        signers,
                    };
                    let body = json::to_vec(&supported).unwrap_or_default();
                    return Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .expect("response"),
                    );
                }
                let raw = match Limited::new(req.into_body(), MAX_HTTP_BODY_BYTES)
                    .collect()
                    .await
                {
                    Ok(collected) => collected.to_bytes().to_vec(),
                    Err(err) if err.is::<LengthLimitError>() => {
                        return Ok(Response::builder()
                            .status(StatusCode::PAYLOAD_TOO_LARGE)
                            .body(Full::new(Bytes::from_static(b"{}")))
                            .expect("response"));
                    }
                    Err(_) => {
                        return Ok(Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Full::new(Bytes::from_static(b"{}")))
                            .expect("response"));
                    }
                };
                let parsed: Result<FacilitatorRequest, _> = json::parse(&raw);
                let Ok(fac) = parsed else {
                    return Ok(Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::new(Bytes::from_static(b"{}")))
                        .expect("response"));
                };
                let payer = fac
                    .payment_payload
                    .payload
                    .get("authorization")
                    .and_then(Value::as_object)
                    .and_then(|a| a.get("from"))
                    .and_then(Value::as_str)
                    .unwrap_or("0x857b06519E91e3A54538791bDbb0E22373e36b66")
                    .to_owned();
                if path.ends_with("/verify") {
                    let resp = VerifyResponse {
                        is_valid: true,
                        invalid_reason: None,
                        invalid_message: None,
                        payer: Some(payer),
                        extensions: None,
                        extra: None,
                    };
                    let body = json::to_vec(&resp).unwrap_or_default();
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(body)))
                        .expect("response"));
                }
                if path.ends_with("/settle") {
                    let resp = SettleResponse {
                        success: true,
                        error_reason: None,
                        error_message: None,
                        payer: Some(payer),
                        transaction:
                            "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                                .to_owned(),
                        network: fac.payment_requirements.network,
                        amount: Some(fac.payment_requirements.amount),
                        extensions: None,
                    };
                    let body = json::to_vec(&resp).unwrap_or_default();
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(body)))
                        .expect("response"));
                }
                Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::from_static(b"{}")))
                    .expect("response"))
            });
            let _ = tokio::time::timeout(
                CONN_TIMEOUT,
                http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo(stream), svc),
            )
            .await;
        });
    }
}

fn default_settings(listen: SocketAddr, facilitator_url: String) -> Settings {
    let mut extra = json::Map::new();
    extra.insert("name".to_owned(), Value::String("USDC".to_owned()));
    extra.insert("version".to_owned(), Value::String("2".to_owned()));

    Settings {
        scheme: "x402".to_owned(),
        facilitator_url,
        facilitator_api_prefix: "/v2/x402".to_owned(),
        facilitator_auth_secret: None,
        replay_ttl_s: DEFAULT_REPLAY_TTL_S,
        routes: vec![RoutePolicy {
            path_prefix: "/paid".to_owned(),
            methods: vec!["GET".to_owned(), "POST".to_owned()],
            resource: ResourceInfo {
                url: format!("http://{listen}/paid"),
                description: Some("Busbar x402 v2 protected endpoint".to_owned()),
                mime_type: Some("application/json".to_owned()),
                service_name: Some("busbar-auth-x402".to_owned()),
                tags: Some(vec!["busbar".to_owned(), "x402".to_owned()]),
                icon_url: None,
            },
            accepts: vec![PaymentRequirements {
                scheme: "exact".to_owned(),
                network: BASE_SEPOLIA.to_owned(),
                amount: "10000".to_owned(),
                asset: BASE_SEPOLIA_USDC.to_owned(),
                pay_to: DEMO_PAY_TO.to_owned(),
                max_timeout_seconds: 60,
                extra: Some(extra),
            }],
        }],
        cors: CorsSettings {
            allowed_origins: vec!["https://app.example".to_owned()],
            max_age_s: 600,
        },
        outbound: None,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let listen: SocketAddr = std::env::var("X402_LISTEN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:4020".to_owned())
        .parse()
        .expect("valid X402_LISTEN_ADDR");

    let (facilitator_url, mock_port) =
        if let Ok(mock_addr) = std::env::var("X402_MOCK_FACILITATOR_ADDR") {
            let addr: SocketAddr = mock_addr.parse().expect("valid X402_MOCK_FACILITATOR_ADDR");
            let mock_listener = TcpListener::bind(addr)
                .await
                .expect("bind mock facilitator");
            let mock_bound = mock_listener.local_addr().expect("mock local_addr");
            tokio::spawn(run_mock_facilitator(mock_listener));
            (format!("http://{mock_bound}"), Some(mock_bound.port()))
        } else {
            (
                std::env::var("X402_FACILITATOR_URL")
                    .unwrap_or_else(|_| "http://127.0.0.1:4021".to_owned()),
                None,
            )
        };

    let listener = TcpListener::bind(listen)
        .await
        .expect("bind resource server");
    let listen_bound = listener.local_addr().expect("resource local_addr");

    let settings = default_settings(listen_bound, facilitator_url);
    settings.validate().expect("valid default settings");
    let fac = HttpFacilitator {
        verify_url: settings.verify_url(),
        settle_url: settings.settle_url(),
    };
    let server = Arc::new(ResourceServer::new_x402(
        settings,
        fac,
        MemoryReplayStore::new(),
    ));

    {
        use std::io::Write;
        match mock_port {
            Some(facilitator_port) => println!(
                "{{\"resource_port\":{},\"facilitator_port\":{facilitator_port}}}",
                listen_bound.port()
            ),
            None => println!(
                "{{\"resource_port\":{},\"facilitator_port\":null}}",
                listen_bound.port()
            ),
        }
        let _ = std::io::stdout().flush();
    }
    eprintln!("busbar-auth-x402 resource server listening on http://{listen_bound}/paid");

    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("resource server accept error: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req: Request<Incoming>| {
                let server = Arc::clone(&server);
                async move {
                    let method = req.method().as_str().to_owned();
                    let path = req.uri().path().to_owned();
                    let authority = req
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let headers: Vec<(String, String)> = req
                        .headers()
                        .iter()
                        .filter_map(|(k, v)| {
                            if let Ok(val) = v.to_str() {
                                Some((k.as_str().to_owned(), val.to_owned()))
                            } else if k.as_str().eq_ignore_ascii_case(HEADER_PAYMENT_SIGNATURE) {
                                Some((k.as_str().to_owned(), "\x01".to_owned()))
                            } else {
                                None
                            }
                        })
                        .collect();
                    let http_req = HttpRequest {
                        method,
                        path,
                        authority,
                        headers,
                    };
                    let res = server
                        .handle(&http_req, |_r| async {
                            HttpResponse {
                                status: 200,
                                headers: vec![(
                                    "content-type".to_owned(),
                                    "application/json".to_owned(),
                                )],
                                body: br#"{"ok":true,"resource":"paid"}"#.to_vec(),
                            }
                        })
                        .await;
                    let mut builder = Response::builder().status(res.status);
                    for (k, v) in res.headers {
                        if let (Ok(hn), Ok(hv)) = (
                            HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(&v),
                        ) {
                            builder = builder.header(hn, hv);
                        }
                    }
                    Ok::<_, hyper::Error>(
                        builder
                            .body(Full::new(Bytes::from(res.body)))
                            .expect("response"),
                    )
                }
            });
            let _ = tokio::time::timeout(
                CONN_TIMEOUT,
                http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo(stream), svc),
            )
            .await;
        });
    }
}
