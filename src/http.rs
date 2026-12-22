//! HTTP/1.1 framing shared by the T3 MCP filter and the Tailcat model proxy.

use anyhow::{Result, bail};
use std::io::{BufRead, Read, Write};

pub struct Head {
    pub first: String,
    pub headers: Vec<(String, String)>,
}

impl Head {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.trim())
    }
    pub fn chunked(&self) -> bool {
        self.get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    }
    pub fn length(&self) -> Option<u64> {
        self.get("content-length").and_then(|v| v.parse().ok())
    }
}

pub fn read_head(r: &mut impl BufRead) -> Result<Option<Head>> {
    let mut r = r.take(128 * 1024);
    let mut first = String::new();
    if r.read_line(&mut first)? == 0 {
        return Ok(None);
    }
    let mut headers = vec![];
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            bail!("connection closed inside the headers");
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
        if headers.len() > 200 {
            bail!("too many headers");
        }
    }
    Ok(Some(Head { first: first.trim_end_matches(['\r', '\n']).to_string(), headers }))
}

const HOP: &[&str] = &["connection", "keep-alive", "proxy-connection", "transfer-encoding", "content-length", "upgrade", "te", "trailer"];

pub fn write_head(w: &mut impl Write, first: &str, headers: &[(String, String)], extra: &[(&str, String)]) -> Result<()> {
    let mut s = format!("{first}\r\n");
    for (k, v) in headers.iter().filter(|(k, _)| !HOP.contains(&k.to_ascii_lowercase().as_str())) {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    for (k, v) in extra {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    w.write_all(s.as_bytes())?;
    Ok(())
}

pub fn read_body(r: &mut impl BufRead, h: &Head) -> Result<Vec<u8>> {
    const MAX: u64 = 64 << 20;
    let mut b = vec![];
    if h.chunked() {
        Dechunk::new(r).take(MAX + 1).read_to_end(&mut b)?;
        if b.len() as u64 > MAX {
            bail!("request body too large");
        }
    } else if let Some(n) = h.length() {
        if n > MAX {
            bail!("request body too large");
        }
        r.take(n).read_to_end(&mut b)?;
        if b.len() as u64 != n {
            bail!("incomplete request body");
        }
    }
    Ok(b)
}

/// Reads the payload of a `Transfer-Encoding: chunked` body.
pub struct Dechunk<R: BufRead> {
    r: R,
    left: u64,
    done: bool,
}

impl<R: BufRead> Dechunk<R> {
    pub fn new(r: R) -> Self {
        Self { r, left: 0, done: false }
    }
}

impl<R: BufRead> Read for Dechunk<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            let mut line = String::new();
            self.r.by_ref().take(8192).read_line(&mut line)?;
            if !line.ends_with('\n') {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            let size = line.trim().split(';').next().unwrap_or("");
            self.left = u64::from_str_radix(size, 16).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size"))?;
            if self.left == 0 {
                // Trailers, then the empty line.
                loop {
                    let mut t = String::new();
                    if self.r.by_ref().take(8192).read_line(&mut t)? == 0 || t.trim().is_empty() {
                        break;
                    }
                }
                self.done = true;
                return Ok(0);
            }
        }
        let want = buf.len().min(self.left as usize);
        let n = self.r.read(&mut buf[..want])?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n as u64;
        if self.left == 0 {
            let mut crlf = [0; 2];
            self.r.read_exact(&mut crlf)?;
            if crlf != *b"\r\n" {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
        }
        Ok(n)
    }
}
