//! HTTP/1.1 GET client for Esplora REST (plain HTTP, keep-alive).

use serde_json::Value;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub struct EsploraClient {
    host: String,
    port: u16,
    stream: BufReader<TcpStream>,
    timeout: Duration,
}

impl EsploraClient {
    pub fn parse_url(url: &str) -> Result<(String, u16), String> {
        let u = url.trim();
        let rest = u.strip_prefix("http://").ok_or_else(|| {
            "esplora url must be http://host:port (no TLS in this client)".to_string()
        })?;
        if rest.contains('/') && rest.find('/').unwrap_or(0) > 0 {
            let hostport = rest.split('/').next().unwrap_or(rest);
            return split_host_port(hostport);
        }
        split_host_port(rest)
    }

    pub async fn connect(url: &str, timeout: Duration) -> Result<Self, String> {
        let (host, port) = Self::parse_url(url)?;
        let stream = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| format!("connect timeout {host}:{port}"))?
            .map_err(|e| e.to_string())?;
        stream.set_nodelay(true).map_err(|e| e.to_string())?;
        Ok(Self {
            host,
            port,
            stream: BufReader::new(stream),
            timeout,
        })
    }

    pub async fn get_json(&mut self, path: &str) -> Result<(Value, u64), String> {
        let (host, port) = (&self.host, self.port);
        let host_hdr = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: keep-alive\r\nAccept: application/json\r\n\r\n"
        );
        let t0 = Instant::now();
        self.stream
            .get_mut()
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(self.timeout, self.stream.read_line(&mut line))
                .await
                .map_err(|_| "read timeout".to_string())?
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("connection closed inside the response headers".into());
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            headers.push(line);
        }
        if headers
            .first()
            .is_none_or(|s| !s.contains(" 200 ") && !s.starts_with("HTTP/1.1 200"))
        {
            return Err(format!(
                "http {}",
                headers.first().map(|s| s.trim()).unwrap_or("no status")
            ));
        }
        let mut len: Option<usize> = None;
        for h in &headers {
            let l = h.to_ascii_lowercase();
            if let Some(rest) = l.strip_prefix("content-length:") {
                len = Some(
                    rest.trim()
                        .parse()
                        .map_err(|_| "bad content-length".to_string())?,
                );
            }
        }
        let body = if let Some(n) = len {
            let mut buf = vec![0u8; n];
            tokio::time::timeout(self.timeout, self.stream.read_exact(&mut buf))
                .await
                .map_err(|_| "read timeout".to_string())?
                .map_err(|e| e.to_string())?;
            buf
        } else {
            return Err("response missing content-length".into());
        };
        let nanos = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let v: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        Ok((v, nanos))
    }
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`. The host comes back without
/// brackets, as the resolver takes it.
fn split_host_port(hostport: &str) -> Result<(String, u16), String> {
    let hostport = hostport.trim().trim_end_matches('/');
    let (host, port) = match hostport.strip_prefix('[') {
        Some(rest) => {
            let (host, after) = rest
                .split_once(']')
                .ok_or_else(|| format!("no ] in {hostport}"))?;
            match after.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None if after.is_empty() => (host, None),
                None => return Err(format!("bad port {after}")),
            }
        }
        None => match hostport.split_once(':') {
            Some((_, port)) if port.contains(':') => {
                return Err(format!("an IPv6 host takes brackets: [{hostport}]"));
            }
            Some((host, port)) => (host, Some(port)),
            None => (hostport, None),
        },
    };
    if host.is_empty() {
        return Err(format!("no host in {hostport}"));
    }
    let port = match port {
        Some(p) => p.parse().map_err(|_| format!("bad port {p}"))?,
        None => 80,
    };
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parse_url_http() {
        let (h, p) = EsploraClient::parse_url("http://127.0.0.1:3000").unwrap();
        assert_eq!((h, p), ("127.0.0.1".into(), 3000));
        assert!(EsploraClient::parse_url("https://x").is_err());
        for (url, port) in [("http://[::1]:3000/", 3000), ("http://[::1]", 80)] {
            let got = EsploraClient::parse_url(url).unwrap();
            assert_eq!(got, ("::1".into(), port), "{url}");
        }
        for bad in [
            "http://::1",
            "http://[::1",
            "http://[::1]3000",
            "http://:3000",
        ] {
            assert!(EsploraClient::parse_url(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn get_json_ok() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let body = b"{\"chain_stats\":{\"tx_count\":3}}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            s.write_all(body).await.unwrap();
        });
        let mut c = EsploraClient::connect(
            &format!("http://127.0.0.1:{}", addr.port()),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let (v, ns) = c.get_json("/scripthash/aa").await.unwrap();
        assert_eq!(v["chain_stats"]["tx_count"], 3);
        assert!(ns > 0);
        // The server is gone: the next request ends, and is an error.
        let next = tokio::time::timeout(Duration::from_secs(5), c.get_json("/")).await;
        assert!(next.expect("no endless read").is_err());
    }

    #[tokio::test]
    async fn an_ipv6_host_header_has_brackets() {
        let Ok(l) = TcpListener::bind("[::1]:0").await else {
            return; // no IPv6 loopback here
        };
        let port = l.local_addr().unwrap().port();
        let asked = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            // Headers cut short: the reader must not wait for a blank line.
            s.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let url = format!("http://[::1]:{port}");
        let mut c = EsploraClient::connect(&url, Duration::from_secs(2))
            .await
            .unwrap();
        let err = c.get_json("/").await.unwrap_err();
        assert!(err.contains("closed"), "{err}");
        let asked = asked.await.unwrap();
        assert!(
            asked.contains(&format!("Host: [::1]:{port}\r\n")),
            "{asked}"
        );
    }
}
