use crate::netguard::{dial_public, is_public_ssrf_target};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub struct HttpsClient {
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

impl HttpsClient {
    pub fn new(timeout: Duration) -> Result<Self, String> {
        // Intentionally use ring to avoid CMake/NASM build requirements of aws-lc-rs.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("tls versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: Arc::new(cfg),
            timeout,
        })
    }

    pub fn get(
        &self,
        url: &str,
        extra_headers: &[(&str, &str)],
        max_bytes: usize,
        max_redirects: usize,
    ) -> Result<HttpResponse, String> {
        self.request_with_redirects("GET", url, extra_headers, None, max_bytes, max_redirects)
    }

    pub fn post_bytes(
        &self,
        url: &str,
        content_type: &str,
        accept: &str,
        payload: &[u8],
        max_bytes: usize,
    ) -> Result<HttpResponse, String> {
        let hdrs = [
            ("Content-Type", content_type),
            ("Accept", accept),
        ];
        self.request_with_redirects("POST", url, &hdrs, Some(payload), max_bytes, 0)
    }

    fn request_with_redirects(
        &self,
        method: &str,
        start_url: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_bytes: usize,
        max_redirects: usize,
    ) -> Result<HttpResponse, String> {
        let mut cur_url = start_url.to_string();
        let initial_host = parse_https_url(&cur_url)?.0;
        for hop in 0..=max_redirects {
            let (host, port, path) = parse_https_url(&cur_url)?;
            let same_host = host.eq_ignore_ascii_case(&initial_host);
            let mut filtered: Vec<(&str, &str)> = Vec::new();
            for &(k, v) in extra_headers {
                if !same_host && (k.eq_ignore_ascii_case("If-None-Match") || k.eq_ignore_ascii_case("If-Modified-Since")) {
                    continue;
                }
                filtered.push((k, v));
            }
            let resp = self.single_request(method, &host, port, &path, &filtered, body, max_bytes)?;
            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) && hop < max_redirects {
                if let Some(loc) = resp.headers.get("location") {
                    if loc.starts_with("https://") {
                        cur_url = loc.clone();
                        continue;
                    }
                    return Err("redirect to non-https URL rejected".to_string());
                }
            }
            return Ok(resp);
        }
        Err(format!("too many redirects (max {max_redirects})"))
    }

    fn single_request(
        &self,
        method: &str,
        host: &str,
        port: u16,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_bytes: usize,
    ) -> Result<HttpResponse, String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !is_public_ssrf_target(ip) {
                return Err(format!("blocked non-public IP {ip}"));
            }
        }
        let tcp = dial_public(host, port, self.timeout)?;
        let _ = tcp.set_read_timeout(Some(self.timeout));
        let _ = tcp.set_write_timeout(Some(self.timeout));
        let server_name: ServerName<'static> = if let Ok(ip) = host.parse::<IpAddr>() {
            ServerName::IpAddress(ip.into())
        } else {
            ServerName::try_from(host.to_string()).map_err(|e| format!("invalid TLS host: {e}"))?
        };
        let conn = ClientConnection::new(self.tls.clone(), server_name)
            .map_err(|e| format!("tls init: {e}"))?;
        let mut stream = StreamOwned::new(conn, tcp);

        let host_hdr = if port == 443 {
            if host.contains(':') { format!("[{host}]") } else { host.to_string() }
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: FiberSaver-Linux/0.1.3\r\nConnection: close\r\n"
        );
        for &(k, v) in extra_headers {
            if !k.contains('\r') && !k.contains('\n') && !v.contains('\r') && !v.contains('\n') {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        if let Some(payload) = body {
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).map_err(|e| format!("tls write hdr: {e}"))?;
        if let Some(payload) = body {
            stream.write_all(payload).map_err(|e| format!("tls write body: {e}"))?;
        }
        stream.flush().map_err(|e| format!("tls flush: {e}"))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        let hdr_end = loop {
            if let Some(pos) = find_header_end(&raw) {
                break pos;
            }
            if raw.len() > 64 * 1024 {
                return Err("HTTP response headers too large".to_string());
            }
            let n = stream.read(&mut chunk).map_err(|e| format!("tls read hdr: {e}"))?;
            if n == 0 {
                return Err("EOF before HTTP response headers".to_string());
            }
            raw.extend_from_slice(&chunk[..n]);
        };
        let hdr_str = std::str::from_utf8(&raw[..hdr_end])
            .map_err(|_| "invalid HTTP header encoding".to_string())?;
        let mut lines = hdr_str.split("\r\n");
        let status_line = lines.next().ok_or("empty HTTP status line")?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .ok_or("missing HTTP status code")?
            .parse()
            .map_err(|_| "bad HTTP status code".to_string())?;
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let mut body_buf = raw[hdr_end + 4..].to_vec();
        if status == 304 || status == 204 {
            return Ok(HttpResponse { status, headers, body: Vec::new() });
        }
        if body_buf.len() > max_bytes {
            return Err("HTTP response exceeds max size".to_string());
        }
        let is_chunked = headers
            .get("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok());

        loop {
            if let Some(cl) = content_len {
                if !is_chunked && body_buf.len() >= cl {
                    body_buf.truncate(cl);
                    break;
                }
            }
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    body_buf.extend_from_slice(&chunk[..n]);
                    if body_buf.len() > max_bytes + 64 * 1024 {
                        return Err("HTTP response exceeds max size".to_string());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("tls read body: {e}")),
            }
        }
        let final_body = if is_chunked {
            decode_chunked(&body_buf, max_bytes)?
        } else {
            if let Some(cl) = content_len {
                if body_buf.len() != cl {
                    return Err("truncated HTTP response body".to_string());
                }
            }
            if body_buf.len() > max_bytes {
                return Err("HTTP response exceeds max size".to_string());
            }
            body_buf
        };
        Ok(HttpResponse {
            status,
            headers,
            body: final_body,
        })
    }
}

pub fn parse_https_url(raw: &str) -> Result<(String, u16, String), String> {
    let s = raw.trim();
    if s.bytes().any(|b| b < 0x20 || b == 0x7F || b == b' ') {
        return Err("URL contains invalid control or whitespace chars".to_string());
    }
    let rest = s.strip_prefix("https://").ok_or("URL must use https://")?;
    let split_idx = rest.find(|c| c == '/' || c == '?' || c == '#');
    let (auth, tail) = match split_idx {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let tail = tail.split('#').next().unwrap_or("/");
    let path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    if auth.contains('@') || auth.is_empty() {
        return Err("URL userinfo is not allowed".to_string());
    }
    let (host, port) = if let Some(after) = auth.strip_prefix('[') {
        let end = after.find(']').ok_or("unclosed IPv6 host")?;
        let h = &after[..end];
        let rem = &after[end + 1..];
        let p = if rem.is_empty() {
            443
        } else if let Some(ps) = rem.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| "bad URL port")?
        } else {
            return Err("invalid URL authority".to_string());
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = auth.rsplit_once(':') {
        (h.to_string(), ps.parse::<u16>().map_err(|_| "bad URL port")?)
    } else {
        (auth.to_string(), 443)
    };
    if host.is_empty() || port == 0 {
        return Err("invalid URL host/port".to_string());
    }
    Ok((host, port, path))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(data: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let rel = data[pos..].windows(2).position(|w| w == b"\r\n").ok_or("malformed chunk header")?;
        let line = std::str::from_utf8(&data[pos..pos + rel]).map_err(|_| "bad chunk size encoding")?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16).map_err(|_| "bad chunk hex size")?;
        pos += rel + 2;
        if size == 0 {
            return Ok(out);
        }
        let end = pos.checked_add(size).ok_or("chunk size overflow")?;
        if end.checked_add(2).map(|e| e > data.len()).unwrap_or(true) {
            return Err("truncated chunk body".to_string());
        }
        if out.len().checked_add(size).map(|n| n > max_bytes).unwrap_or(true) {
            return Err("chunked body exceeds max size".to_string());
        }
        if &data[end..end + 2] != b"\r\n" {
            return Err("missing chunk trailing CRLF".to_string());
        }
        out.extend_from_slice(&data[pos..end]);
        pos = end + 2;
    }
    Err("missing terminating zero chunk".to_string())
}
