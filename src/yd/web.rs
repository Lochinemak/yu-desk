//! Serves the built web console from disk, for every path the API does not claim.

use super::Yd;
use axum::{
    extract::Extension,
    http::{header, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::tokio;
use serde_json::json;
use std::path::{Path, PathBuf};

fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|x| x.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "txt" => "text/plain; charset=utf-8",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Maps a request path to a file under `root`, refusing anything that could step outside it.
fn resolve(root: &Path, request_path: &str) -> Option<PathBuf> {
    let mut path = root.to_path_buf();
    for part in request_path.split('/').filter(|x| !x.is_empty()) {
        if part.starts_with('.') || part.contains('\\') || part.contains(':') || part.contains('%')
        {
            return None;
        }
        path.push(part);
    }
    Some(path)
}

pub(crate) async fn serve(Extension(yd): Extension<Yd>, uri: Uri) -> Response {
    let request_path = uri.path();
    // Clients tell an unsupported API apart from a failing one by the 404, so an unknown
    // API path must never be answered with the console page.
    if request_path == "/api" || request_path.starts_with("/api/") {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "Not found" }))).into_response();
    }
    let root = &yd.cfg.web_dir;
    let index = root.join("index.html");
    let file = match resolve(root, request_path) {
        Some(path) if path != *root && tokio::fs::metadata(&path).await.map(|m| m.is_file()).unwrap_or(false) => path,
        // Paths without a file belong to the console's own navigation.
        Some(_) if !request_path.starts_with("/assets/") => index.clone(),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    match tokio::fs::read(&file).await {
        Ok(bytes) => {
            // Asset file names carry a hash of their content; the page that names them does not.
            let cache = if request_path.starts_with("/assets/") {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            (
                [
                    (header::CONTENT_TYPE, content_type(&file)),
                    (header::CACHE_CONTROL, cache),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                bytes,
            )
                .into_response()
        }
        Err(_) if file == index => (
            StatusCode::NOT_FOUND,
            "The web console is not installed on this server (set WEB_DIR to its built files).",
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_stays_inside_root() {
        let root = Path::new("/srv/web");
        assert_eq!(resolve(root, "/"), Some(PathBuf::from("/srv/web")));
        assert_eq!(
            resolve(root, "/assets/app.js"),
            Some(PathBuf::from("/srv/web/assets/app.js"))
        );
        assert_eq!(resolve(root, "/../etc/passwd"), None);
        assert_eq!(resolve(root, "/a/..%2f..%2fetc"), None);
        assert_eq!(resolve(root, "/.env"), None);
        assert_eq!(resolve(root, "/a\\b"), None);
        assert_eq!(resolve(root, "/c:/windows"), None);
    }

    #[test]
    fn content_types() {
        assert_eq!(content_type(Path::new("a/index.html")), "text/html; charset=utf-8");
        assert_eq!(content_type(Path::new("x.JS")), "text/javascript; charset=utf-8");
        assert_eq!(content_type(Path::new("noext")), "application/octet-stream");
    }
}
