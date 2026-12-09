//! API requests carried over the rendezvous connection.
//!
//! Where the API port cannot be reached (a firewall that only lets the rendezvous port
//! through), clients wrap their API calls in `HttpProxyRequest` messages on the encrypted
//! rendezvous connection instead. Each one is answered by the same router that serves the
//! API port, as if it had arrived there from the client's address.

use super::{http, Yd};
use axum::{
    body::{Body, HttpBody},
    extract::ConnectInfo,
    http::{header, Method, Request},
};
use hbb_common::rendezvous_proto::{HeaderEntry, HttpProxyRequest, HttpProxyResponse};
use std::net::SocketAddr;
use tower_service::Service;

/// Largest reply passed back. Listings are paged, so nothing legitimate comes close.
const MAX_REPLY: usize = 4 << 20;

pub(crate) async fn handle(yd: &Yd, req: HttpProxyRequest, peer: SocketAddr) -> HttpProxyResponse {
    match forward(yd, req, peer).await {
        Ok(resp) => resp,
        Err(error) => HttpProxyResponse {
            error: error.to_owned(),
            ..Default::default()
        },
    }
}

async fn forward(
    yd: &Yd,
    req: HttpProxyRequest,
    peer: SocketAddr,
) -> Result<HttpProxyResponse, &'static str> {
    if !req.path.starts_with("/api/") {
        return Err("Only the API can be reached this way");
    }
    let method = match req.method.to_ascii_uppercase().as_str() {
        "GET" => Method::GET,
        "POST" => Method::POST,
        "PUT" => Method::PUT,
        "PATCH" => Method::PATCH,
        "DELETE" => Method::DELETE,
        _ => return Err("Unsupported method"),
    };
    let mut builder = Request::builder().method(method).uri(req.path.as_str());
    for entry in &req.headers {
        // Only what a handler reads. In particular nothing that names the caller's
        // address: that is `peer`, whatever the client claims.
        let name = entry.name.to_ascii_lowercase();
        if matches!(name.as_str(), "authorization" | "content-type" | "accept") {
            builder = builder.header(name, entry.value.as_str());
        }
    }
    let mut request = builder
        .body(Body::from(req.body.to_vec()))
        .map_err(|_| "Invalid request")?;
    request.extensions_mut().insert(ConnectInfo(peer));

    let mut app = http::router(yd.clone());
    let response = match app.call(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    let status = response.status().as_u16() as i32;
    let mut headers = Vec::new();
    if let Some(value) = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|x| x.to_str().ok())
    {
        headers.push(HeaderEntry {
            name: "content-type".to_owned(),
            value: value.to_owned(),
            ..Default::default()
        });
    }
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|_| "Failed to read the reply")?;
        if bytes.len() + chunk.len() > MAX_REPLY {
            return Err("The reply is too large");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(HttpProxyResponse {
        status,
        headers,
        body: bytes.into(),
        ..Default::default()
    })
}
