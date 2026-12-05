//! sbx-style output: `--format table|json|yaml`, `--json`, aligned tables,
//! and confirmation prompts.

use anyhow::{Result, bail};
use clap::{Args, ValueEnum};
use serde_json::Value;
use std::io::{IsTerminal, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Table,
    Json,
    Yaml,
}

#[derive(Debug, Clone, Args, Default)]
pub struct FmtArgs {
    /// Output format: table, json or yaml
    #[arg(long, value_enum)]
    pub format: Option<Format>,
    /// Output in JSON format
    #[arg(long)]
    pub json: bool,
}

impl FmtArgs {
    pub fn get(&self) -> Format {
        if self.json { Format::Json } else { self.format.unwrap_or(Format::Table) }
    }
    pub fn structured(&self) -> bool {
        self.get() != Format::Table
    }
}

/// Print `v` as JSON or YAML. Returns false for table format.
pub fn structured(fmt: Format, v: &Value) -> Result<bool> {
    match fmt {
        Format::Json => println!("{}", serde_json::to_string_pretty(v)?),
        Format::Yaml => print!("{}", serde_yaml::to_string(v)?),
        Format::Table => return Ok(false),
    }
    Ok(true)
}

/// Print an aligned table with upper-case headers.
pub fn table(headers: &[&str], rows: &[Vec<String>]) {
    let mut w: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            if i < w.len() {
                w[i] = w[i].max(c.chars().count());
            }
        }
    }
    let line = |cells: Vec<&str>| {
        let n = cells.len();
        let mut s = String::new();
        for (i, c) in cells.into_iter().enumerate() {
            if i + 1 == n {
                s.push_str(c);
            } else {
                s.push_str(&format!("{c:<width$}   ", width = w[i]));
            }
        }
        println!("{}", s.trim_end());
    };
    line(headers.to_vec());
    for r in rows {
        line(r.iter().map(String::as_str).collect());
    }
}

/// A key/value block (`inspect`-style).
pub fn kv(rows: &[(&str, String)]) {
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    for (k, v) in rows {
        println!("{:<w$}  {v}", format!("{k}:"), w = w + 1);
    }
}

pub fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Ask a yes/no question. `force` answers yes; without a terminal (or with
/// `--no-input`) the command fails with the flag to pass instead.
pub fn confirm(prompt: &str, force: bool, no_input: bool, flag: &str) -> Result<bool> {
    if force {
        return Ok(true);
    }
    if no_input || !interactive() {
        bail!("{prompt}: confirmation required; pass {flag} to proceed without a prompt");
    }
    eprint!("{prompt} [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// Read a secret: from stdin when piped, or a hidden prompt on a terminal.
pub fn read_secret(prompt: &str, no_input: bool) -> Result<String> {
    use std::io::Read;
    if !std::io::stdin().is_terminal() {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        return Ok(s.trim_end_matches(['\n', '\r']).to_string());
    }
    if no_input {
        bail!("no value given; pass --token or pipe the value on stdin");
    }
    eprint!("{prompt}: ");
    std::io::stderr().flush()?;
    let _ = std::process::Command::new("stty").arg("-echo").stdin(std::process::Stdio::inherit()).status();
    let mut line = String::new();
    let r = std::io::stdin().read_line(&mut line);
    let _ = std::process::Command::new("stty").arg("echo").stdin(std::process::Stdio::inherit()).status();
    eprintln!();
    r?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

/// RFC 3339 UTC timestamp for unix seconds.
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // Civil-from-days (Howard Hinnant).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Parse sbx `until=` values: RFC 3339, unix seconds, or a Go duration
/// before now (`168h`, `1h30m`).
pub fn parse_until(v: &str) -> Result<u64> {
    let now = crate::netpolicy::now();
    if let Ok(n) = v.parse::<u64>() {
        return Ok(n);
    }
    if let Some(d) = parse_duration(v) {
        return Ok(now.saturating_sub(d));
    }
    // YYYY-MM-DD[THH:MM:SS[Z]]
    let b = v.as_bytes();
    if b.len() >= 10 && b[4] == b'-' && b[7] == b'-' {
        let num = |r: std::ops::Range<usize>| v.get(r).and_then(|x| x.parse::<i64>().ok());
        let (y, m, d) = (num(0..4), num(5..7), num(8..10));
        if let (Some(y), Some(m), Some(d)) = (y, m, d) {
            let (hh, mm, ss) = if b.len() >= 19 { (num(11..13).unwrap_or(0), num(14..16).unwrap_or(0), num(17..19).unwrap_or(0)) } else { (0, 0, 0) };
            let y2 = if m <= 2 { y - 1 } else { y };
            let era = y2.div_euclid(400);
            let yoe = y2 - era * 400;
            let mp = if m > 2 { m - 3 } else { m + 9 };
            let doy = (153 * mp + 2) / 5 + d - 1;
            let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            let days = era * 146097 + doe - 719468;
            return Ok((days * 86400 + hh * 3600 + mm * 60 + ss).max(0) as u64);
        }
    }
    bail!("invalid timestamp {v:?} (RFC 3339, unix seconds, or a duration such as 168h)")
}

/// Go-style duration (`90s`, `1h30m`, `2H`) in seconds.
pub fn parse_duration(v: &str) -> Option<u64> {
    let v = v.to_ascii_lowercase();
    if v.is_empty() {
        return None;
    }
    let mut total = 0f64;
    let mut num = String::new();
    let mut chars = v.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            continue;
        }
        let mut unit = c.to_string();
        if c == 'm' && chars.peek() == Some(&'s') {
            unit.push(chars.next().unwrap());
        }
        let n: f64 = num.parse().ok()?;
        num.clear();
        total += n * match unit.as_str() {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 0.001,
            _ => return None,
        };
        any = true;
    }
    if !num.is_empty() || !any {
        return None;
    }
    Some(total as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(parse_until("2026-01-01T00:00:00Z").unwrap(), 1_767_225_600);
        assert_eq!(parse_until("1767225600").unwrap(), 1_767_225_600);
        assert_eq!(parse_duration("1h30m"), Some(5400));
        assert_eq!(parse_duration("168H"), Some(604800));
        assert_eq!(parse_duration("5x"), None);
        assert!(parse_until("garbage").is_err());
    }
}
