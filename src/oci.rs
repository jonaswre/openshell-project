//! A small OCI distribution client (over the host's `curl`) for v1/v2 kit
//! artifacts, which are not container images and so cannot go through
//! `docker pull`/`push`. Formats follow docker/sbx-kits-contrib OCI-v2.md.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use sha2::Digest;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ART_V2: &str = "application/vnd.docker.sandbox.kit.v2";
pub const CFG_V2: &str = "application/vnd.docker.sandbox.kit.v2.spec+yaml";
pub const ART_V1: &str = "application/vnd.docker.sandbox.kit.v1";
pub const LAYER_V1: &str = "application/vnd.docker.sandbox.kit.v1.content.zip";
pub const LAYER_TGZ: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const EMPTY: &str = "application/vnd.oci.empty.v1+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ref {
    pub registry: String,
    pub repo: String,
    /// Tag or `sha256:` digest.
    pub reference: String,
}

pub fn parse_ref(s: &str) -> Result<Ref> {
    let s = s.strip_prefix("oci://").unwrap_or(s);
    let (name, reference) = if let Some((n, d)) = s.split_once('@') {
        (n.to_string(), d.to_string())
    } else {
        match s.rsplit_once(':') {
            Some((n, t)) if !t.contains('/') => (n.to_string(), t.to_string()),
            _ => (s.to_string(), "latest".to_string()),
        }
    };
    let first = name.split('/').next().unwrap_or("");
    let (registry, repo) = if name.contains('/') && (first.contains('.') || first.contains(':') || first == "localhost") {
        let (r, p) = name.split_once('/').unwrap();
        (r.to_string(), p.to_string())
    } else if name.contains('/') {
        ("docker.io".to_string(), name.clone())
    } else {
        ("docker.io".to_string(), format!("library/{name}"))
    };
    if repo.is_empty() {
        bail!("invalid reference {s:?}");
    }
    Ok(Ref { registry, repo, reference })
}

fn api_host(registry: &str) -> String {
    if registry == "docker.io" { "registry-1.docker.io".into() } else { registry.into() }
}

fn scheme(registry: &str) -> &'static str {
    let host = registry.split(':').next().unwrap_or(registry);
    if host == "localhost" || host == "127.0.0.1" || host == "::1" { "http" } else { "https" }
}

pub fn sha256(data: &[u8]) -> String {
    format!("sha256:{}", sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() { out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char) } else { out.push('=') }
        }
    }
    out
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s.bytes().filter(|b| *b != b'=' && !b.is_ascii_whitespace()).collect();
    let mut out = vec![];
    for c in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, b) in c.iter().enumerate() {
            n |= val(*b)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if c.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if c.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// `user:password` for a registry from Docker's config and helpers.
fn credentials(registry: &str) -> Option<String> {
    let cfg_dir = std::env::var_os("DOCKER_CONFIG").map(PathBuf::from).unwrap_or_else(|| crate::state::home().join(".docker"));
    let cfg: Value = serde_json::from_str(&std::fs::read_to_string(cfg_dir.join("config.json")).ok()?).ok()?;
    let keys: Vec<String> = if registry == "docker.io" {
        vec!["https://index.docker.io/v1/".into(), "index.docker.io".into(), "docker.io".into(), "registry-1.docker.io".into()]
    } else {
        vec![registry.into(), format!("https://{registry}"), format!("http://{registry}")]
    };
    let helper = keys.iter().find_map(|k| cfg["credHelpers"][k].as_str().map(String::from)).or_else(|| cfg["credsStore"].as_str().map(String::from));
    if let Some(h) = helper {
        for k in &keys {
            let out = Command::new(format!("docker-credential-{h}"))
                .arg("get")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .ok()
                .and_then(|mut c| {
                    c.stdin.take()?.write_all(k.as_bytes()).ok()?;
                    c.wait_with_output().ok()
                });
            if let Some(o) = out.filter(|o| o.status.success()) {
                if let Ok(v) = serde_json::from_slice::<Value>(&o.stdout) {
                    if let (Some(u), Some(p)) = (v["Username"].as_str(), v["Secret"].as_str()) {
                        return Some(format!("{u}:{p}"));
                    }
                }
            }
        }
    }
    keys.iter().find_map(|k| cfg["auths"][k]["auth"].as_str()).and_then(unb64).map(|b| String::from_utf8_lossy(&b).into_owned())
}

pub struct Client {
    r: Ref,
    auth: Option<String>,
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

fn curl(method: &str, url: &str, headers: &[String], body: Option<&[u8]>) -> Result<Resp> {
    let dir = std::env::temp_dir();
    let tag = format!("{}-{}", std::process::id(), crate::netpolicy::now());
    let (hf, bf, inf) = (dir.join(format!("osbx-oci-h-{tag}")), dir.join(format!("osbx-oci-b-{tag}")), dir.join(format!("osbx-oci-i-{tag}")));
    let mut c = Command::new("curl");
    c.args(["-sS", "--max-time", "300", "-D"]).arg(&hf).arg("-o").arg(&bf).args(["-w", "%{http_code}"]);
    if method == "HEAD" {
        c.arg("--head");
    } else {
        c.args(["-X", method]);
    }
    for h in headers {
        c.args(["-H", h]);
    }
    if let Some(b) = body {
        std::fs::write(&inf, b)?;
        c.arg("--data-binary").arg(format!("@{}", inf.display()));
    }
    c.arg(url);
    let o = c.output().context("OCI registry access needs curl on the host")?;
    let _ = std::fs::remove_file(&inf);
    let head = std::fs::read_to_string(&hf).unwrap_or_default();
    let body = std::fs::read(&bf).unwrap_or_default();
    let _ = std::fs::remove_file(&hf);
    let _ = std::fs::remove_file(&bf);
    if !o.status.success() {
        bail!("{method} {url}: {}", String::from_utf8_lossy(&o.stderr).trim());
    }
    let status = String::from_utf8_lossy(&o.stdout).trim().parse().unwrap_or(0);
    let headers = head.lines().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    Ok(Resp { status, headers, body })
}

impl Client {
    pub fn new(r: Ref) -> Client {
        Client { r, auth: None }
    }

    fn url(&self, path: &str) -> String {
        format!("{}://{}/v2/{}/{path}", scheme(&self.r.registry), api_host(&self.r.registry), self.r.repo)
    }

    fn authorize(&mut self, challenge: &str, push: bool) -> Result<()> {
        let creds = credentials(&self.r.registry);
        if challenge.to_ascii_lowercase().starts_with("basic") {
            let c = creds.with_context(|| format!("{} needs credentials (docker login {})", self.r.registry, self.r.registry))?;
            self.auth = Some(format!("Basic {}", b64(c.as_bytes())));
            return Ok(());
        }
        let param = |k: &str| challenge.split(&format!("{k}=\"")).nth(1).and_then(|x| x.split('"').next()).map(String::from);
        let realm = param("realm").context("registry auth challenge has no realm")?;
        let scope = format!("repository:{}:{}", self.r.repo, if push { "pull,push" } else { "pull" });
        let mut url = format!("{realm}?scope={scope}");
        if let Some(s) = param("service") {
            url.push_str(&format!("&service={s}"));
        }
        let mut h = vec![];
        if let Some(c) = &creds {
            h.push(format!("Authorization: Basic {}", b64(c.as_bytes())));
        }
        let r = curl("GET", &url, &h, None)?;
        if r.status != 200 {
            bail!("registry token request failed (HTTP {}); log in with `docker login {}`", r.status, self.r.registry);
        }
        let v: Value = serde_json::from_slice(&r.body)?;
        let t = v["token"].as_str().or(v["access_token"].as_str()).context("registry returned no token")?;
        self.auth = Some(format!("Bearer {t}"));
        Ok(())
    }

    fn req(&mut self, method: &str, url: &str, headers: &[String], body: Option<&[u8]>, push: bool) -> Result<Resp> {
        for attempt in 0..2 {
            let mut h = headers.to_vec();
            if let Some(a) = &self.auth {
                h.push(format!("Authorization: {a}"));
            }
            let r = curl(method, url, &h, body)?;
            if r.status == 401 && attempt == 0 {
                let ch = r.header("www-authenticate").unwrap_or("Basic").to_string();
                self.authorize(&ch, push)?;
                continue;
            }
            return Ok(r);
        }
        unreachable!()
    }

    /// The manifest (resolving an index to its first image manifest).
    pub fn manifest(&mut self) -> Result<(Value, String)> {
        let accept = format!("Accept: {MANIFEST}, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json");
        let url = self.url(&format!("manifests/{}", self.r.reference));
        let r = self.req("GET", &url, std::slice::from_ref(&accept), None, false)?;
        if r.status != 200 {
            bail!("{}/{}:{}: HTTP {}", self.r.registry, self.r.repo, self.r.reference, r.status);
        }
        let digest = sha256(&r.body);
        if self.r.reference.starts_with("sha256:") && digest != self.r.reference {
            bail!("manifest digest mismatch");
        }
        let v: Value = serde_json::from_slice(&r.body)?;
        if let Some(ms) = v["manifests"].as_array() {
            let m = ms
                .iter()
                .find(|m| m["platform"]["architecture"] == "amd64" || m["platform"].is_null())
                .or(ms.first())
                .context("empty index")?;
            let d = m["digest"].as_str().context("index entry without digest")?.to_string();
            let mut sub = Client { r: Ref { reference: d, ..self.r.clone() }, auth: self.auth.clone() };
            return sub.manifest();
        }
        Ok((v, digest))
    }

    pub fn blob(&mut self, digest: &str) -> Result<Vec<u8>> {
        let url = self.url(&format!("blobs/{digest}"));
        let mut r = self.req("GET", &url, &[], None, false)?;
        // Registries may redirect blobs to storage.
        if (300..400).contains(&r.status) {
            let loc = r.header("location").context("redirect without location")?.to_string();
            r = curl("GET", &loc, &[], None)?;
        }
        if r.status != 200 {
            bail!("blob {digest}: HTTP {}", r.status);
        }
        if sha256(&r.body) != digest {
            bail!("blob {digest}: digest mismatch");
        }
        Ok(r.body)
    }

    pub fn push_blob(&mut self, data: &[u8]) -> Result<Value> {
        let digest = sha256(data);
        let head = self.req("HEAD", &self.url(&format!("blobs/{digest}")), &[], None, true)?;
        if head.status != 200 {
            let start = self.req("POST", &self.url("blobs/uploads/"), &["Content-Length: 0".into()], Some(b""), true)?;
            if start.status != 202 {
                bail!("starting blob upload: HTTP {}", start.status);
            }
            let loc = start.header("location").context("upload without location")?.to_string();
            let loc = if loc.starts_with('/') { format!("{}://{}{loc}", scheme(&self.r.registry), api_host(&self.r.registry)) } else { loc };
            let sep = if loc.contains('?') { '&' } else { '?' };
            let put = self.req("PUT", &format!("{loc}{sep}digest={digest}"), &["Content-Type: application/octet-stream".into()], Some(data), true)?;
            if put.status != 201 {
                bail!("uploading blob: HTTP {}", put.status);
            }
        }
        Ok(json!({"digest": digest, "size": data.len()}))
    }

    pub fn put_manifest(&mut self, body: &[u8]) -> Result<String> {
        let url = self.url(&format!("manifests/{}", self.r.reference));
        let r = self.req("PUT", &url, &[format!("Content-Type: {MANIFEST}")], Some(body), true)?;
        if r.status != 201 {
            bail!("pushing manifest: HTTP {}: {}", r.status, String::from_utf8_lossy(&r.body));
        }
        Ok(sha256(body))
    }
}

/// Kit format of a manifest: Some(1|2) for v1/v2 artifacts, None for an
/// image (a v3 kit or a plain image).
pub fn kit_format(m: &Value) -> Option<u8> {
    let art = m["artifactType"].as_str().unwrap_or("");
    if art == ART_V2 || m["config"]["mediaType"] == CFG_V2 {
        return Some(2);
    }
    let layers = m["layers"].as_array().cloned().unwrap_or_default();
    if art == ART_V1 || layers.iter().any(|l| l["mediaType"] == LAYER_V1) {
        return Some(1);
    }
    None
}

// ------------------------------------------------------------------ tar

fn tar_header(name: &str, size: usize, dir: bool) -> Result<[u8; 512]> {
    let mut h = [0u8; 512];
    let (prefix, base) = if name.len() > 100 {
        let i = name[..name.len().min(155)].rfind('/').context("tar path too long")?;
        (&name[..i], &name[i + 1..])
    } else {
        ("", name)
    };
    if base.len() > 100 {
        bail!("tar path too long: {name}");
    }
    h[..base.len()].copy_from_slice(base.as_bytes());
    let oct = |v: u64, w: usize| format!("{v:0width$o}\0", width = w - 1);
    h[100..108].copy_from_slice(oct(if dir { 0o755 } else { 0o644 }, 8).as_bytes());
    h[108..116].copy_from_slice(oct(1000, 8).as_bytes());
    h[116..124].copy_from_slice(oct(1000, 8).as_bytes());
    h[124..136].copy_from_slice(oct(size as u64, 12).as_bytes());
    h[136..148].copy_from_slice(oct(0, 12).as_bytes());
    h[156] = if dir { b'5' } else { b'0' };
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| *b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    Ok(h)
}

fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let ft = e.file_type()?;
        if ft.is_symlink() {
            bail!("{}: kit files cannot be symlinks", p.display());
        }
        if ft.is_dir() {
            walk(&p, base, out)?;
        } else if ft.is_file() {
            out.push((p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"), p));
        }
    }
    Ok(())
}

/// The deterministic v2 payload layer: files/home → home/agent/,
/// files/workspace → workspace/; mode 0644, uid/gid 1000, mtime 0.
pub fn pack_v2_layer(kit_dir: &Path) -> Result<Vec<u8>> {
    let mut files: Vec<(String, PathBuf)> = vec![];
    for (sub, prefix) in [("files/home", "home/agent"), ("files/workspace", "workspace")] {
        let d = kit_dir.join(sub);
        if d.is_dir() {
            let mut v = vec![];
            walk(&d, &d, &mut v)?;
            files.extend(v.into_iter().map(|(rel, p)| (format!("{prefix}/{rel}"), p)));
        }
    }
    let mut tar = vec![];
    for (name, path) in &files {
        let data = std::fs::read(path)?;
        tar.extend_from_slice(&tar_header(name, data.len(), false)?);
        tar.extend_from_slice(&data);
        tar.resize(tar.len().div_ceil(512) * 512, 0);
    }
    tar.extend_from_slice(&[0u8; 1024]);
    let mut gz = flate2::GzBuilder::new().mtime(0).operating_system(0).write(vec![], flate2::Compression::default());
    gz.write_all(&tar)?;
    Ok(gz.finish()?)
}

/// Unpack a v2 layer into `<dir>/files/{home,workspace}`.
pub fn unpack_v2_layer(data: &[u8], dir: &Path) -> Result<()> {
    let mut tar = vec![];
    flate2::read::GzDecoder::new(data).read_to_end(&mut tar).context("decompressing the kit layer")?;
    let mut off = 0;
    while off + 512 <= tar.len() {
        let h = &tar[off..off + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let field = |r: std::ops::Range<usize>| String::from_utf8_lossy(&h[r]).trim_end_matches('\0').to_string();
        let name = {
            let (pre, base) = (field(345..500), field(0..100));
            if pre.is_empty() { base } else { format!("{pre}/{base}") }
        };
        let size = usize::from_str_radix(field(124..136).trim(), 8).unwrap_or(0);
        let typ = h[156];
        off += 512;
        let body = tar.get(off..off + size).context("truncated kit layer")?.to_vec();
        off += size.div_ceil(512) * 512;
        match typ {
            b'5' => continue,
            b'0' | 0 => {}
            _ => bail!("kit layer entry {name}: only regular files are allowed"),
        }
        let clean = name.trim_start_matches("./");
        if clean.starts_with('/') || clean.split('/').any(|c| c == ".." || c.is_empty() || c == ".") {
            bail!("kit layer entry {name}: path escapes the kit");
        }
        let target = if let Some(r) = clean.strip_prefix("home/agent/") {
            dir.join("files/home").join(r)
        } else if let Some(r) = clean.strip_prefix("workspace/") {
            dir.join("files/workspace").join(r)
        } else {
            bail!("kit layer entry {name}: must be under home/agent/ or workspace/");
        };
        std::fs::create_dir_all(target.parent().unwrap())?;
        std::fs::write(&target, body)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

/// Whole directory as a deterministic tar.gz (`kit pull` output for v2).
pub fn tar_gz_dir(dir: &Path) -> Result<Vec<u8>> {
    let mut files = vec![];
    walk(dir, dir, &mut files)?;
    let mut tar = vec![];
    for (name, path) in &files {
        let data = std::fs::read(path)?;
        tar.extend_from_slice(&tar_header(name, data.len(), false)?);
        tar.extend_from_slice(&data);
        tar.resize(tar.len().div_ceil(512) * 512, 0);
    }
    tar.extend_from_slice(&[0u8; 1024]);
    let mut gz = flate2::GzBuilder::new().mtime(0).operating_system(0).write(vec![], flate2::Compression::default());
    gz.write_all(&tar)?;
    Ok(gz.finish()?)
}

/// Extract a tar.gz kit archive (regular files only, no path escapes).
pub fn untar_gz(data: &[u8], dir: &Path) -> Result<()> {
    let mut tar = vec![];
    flate2::read::GzDecoder::new(data).read_to_end(&mut tar).context("decompressing the kit archive")?;
    let mut off = 0;
    while off + 512 <= tar.len() {
        let h = &tar[off..off + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let field = |r: std::ops::Range<usize>| String::from_utf8_lossy(&h[r]).trim_end_matches('\0').to_string();
        let (pre, base) = (field(345..500), field(0..100));
        let name = if pre.is_empty() { base } else { format!("{pre}/{base}") };
        let size = usize::from_str_radix(field(124..136).trim(), 8).unwrap_or(0);
        let typ = h[156];
        off += 512;
        let body = tar.get(off..off + size).context("truncated archive")?.to_vec();
        off += size.div_ceil(512) * 512;
        if typ != b'0' && typ != 0 {
            continue;
        }
        let clean = name.trim_start_matches("./");
        if clean.starts_with('/') || clean.split('/').any(|c| c == "..") {
            bail!("archive entry {name} escapes the kit");
        }
        let t = dir.join(clean);
        std::fs::create_dir_all(t.parent().unwrap())?;
        std::fs::write(t, body)?;
    }
    Ok(())
}

fn now_rfc3339() -> String {
    crate::out::rfc3339(crate::netpolicy::now())
}

/// Push a v1/v2 kit directory as an OCI artifact.
pub fn push_kit(dir: &Path, reference: &str) -> Result<String> {
    let spec_path = if dir.join("spec.yaml").is_file() { dir.join("spec.yaml") } else { dir.join("spec.yml") };
    let spec_raw = std::fs::read(&spec_path).with_context(|| format!("{}: no spec.yaml", dir.display()))?;
    let spec: serde_yaml::Value = serde_yaml::from_slice(&spec_raw)?;
    let schema = spec["schemaVersion"].as_str().unwrap_or("1").to_string();
    let name = spec["name"].as_str().context("spec.yaml has no name")?.to_string();
    let kind = spec["kind"].as_str().unwrap_or("mixin").to_string();
    let r = parse_ref(reference)?;
    let mut c = Client::new(r);
    let mut ann = serde_json::Map::new();
    ann.insert("vnd.docker.sandbox.kit.name".into(), json!(name));
    ann.insert("vnd.docker.sandbox.kit.kind".into(), json!(kind));
    if let Some(v) = spec["version"].as_str() {
        ann.insert("vnd.docker.sandbox.kit.version".into(), json!(v));
    }
    ann.insert("org.opencontainers.image.title".into(), json!(spec["displayName"].as_str().unwrap_or(&name)));
    if let Some(d) = spec["description"].as_str() {
        ann.insert("org.opencontainers.image.description".into(), json!(d));
    }
    if let Some(s) = spec["sourceURL"].as_str() {
        ann.insert("org.opencontainers.image.source".into(), json!(s));
    }
    ann.insert("org.opencontainers.image.created".into(), json!(now_rfc3339()));
    let manifest = if schema == "2" {
        let layer = pack_v2_layer(dir)?;
        let mut cfg = c.push_blob(&spec_raw)?;
        cfg["mediaType"] = json!(CFG_V2);
        let mut l = c.push_blob(&layer)?;
        l["mediaType"] = json!(LAYER_TGZ);
        json!({"schemaVersion": 2, "mediaType": MANIFEST, "artifactType": ART_V2, "config": cfg, "layers": [l], "annotations": ann})
    } else {
        let zip_path = std::env::temp_dir().join(format!("osbx-kit-v1-{}.zip", std::process::id()));
        crate::commands::zip_dir_pub(dir, &zip_path)?;
        let data = std::fs::read(&zip_path)?;
        let _ = std::fs::remove_file(&zip_path);
        let mut cfg = c.push_blob(b"{}")?;
        cfg["mediaType"] = json!(EMPTY);
        let mut l = c.push_blob(&data)?;
        l["mediaType"] = json!(LAYER_V1);
        json!({"schemaVersion": 2, "mediaType": MANIFEST, "artifactType": ART_V1, "config": cfg, "layers": [l], "annotations": ann})
    };
    c.put_manifest(serde_json::to_string(&manifest)?.as_bytes())
}

/// Pull a v1/v2 kit artifact into a fresh directory. `None` if the reference
/// is an image (v3 kit), not an artifact.
pub fn pull_kit(reference: &str) -> Result<Option<(u8, PathBuf, Vec<u8>)>> {
    let r = parse_ref(reference)?;
    let mut c = Client::new(r);
    let (m, _) = c.manifest()?;
    let Some(fmt) = kit_format(&m) else { return Ok(None) };
    let dir = std::env::temp_dir().join(format!("osbx-kit-oci-{}-{}", std::process::id(), crate::netpolicy::now()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let layers = m["layers"].as_array().cloned().unwrap_or_default();
    if fmt == 2 {
        let cfg = c.blob(m["config"]["digest"].as_str().context("manifest without config")?)?;
        std::fs::write(dir.join("spec.yaml"), &cfg)?;
        let tgz: Vec<&Value> = layers.iter().filter(|l| l["mediaType"] == LAYER_TGZ).collect();
        if tgz.len() != 1 {
            bail!("a v2 kit needs exactly one tar+gzip layer, found {}", tgz.len());
        }
        let data = c.blob(tgz[0]["digest"].as_str().unwrap_or(""))?;
        unpack_v2_layer(&data, &dir)?;
        Ok(Some((2, dir, data)))
    } else {
        let l = layers.iter().find(|l| l["mediaType"] == LAYER_V1).context("v1 kit without a ZIP layer")?;
        let data = c.blob(l["digest"].as_str().unwrap_or(""))?;
        let zip_path = dir.with_extension("zip");
        std::fs::write(&zip_path, &data)?;
        Ok(Some((1, zip_path, data)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs() {
        assert_eq!(parse_ref("org/kit:1").unwrap(), Ref { registry: "docker.io".into(), repo: "org/kit".into(), reference: "1".into() });
        assert_eq!(parse_ref("localhost:5005/a/b").unwrap().reference, "latest");
        assert_eq!(parse_ref("ghcr.io/o/k@sha256:ab").unwrap().reference, "sha256:ab");
        assert_eq!(parse_ref("alpine").unwrap().repo, "library/alpine");
        assert_eq!(b64(b"user:pw"), "dXNlcjpwdw==");
        assert_eq!(unb64("dXNlcjpwdw==").unwrap(), b"user:pw");
    }

    #[test]
    fn v2_layer_roundtrip_and_determinism() {
        let d = std::env::temp_dir().join(format!("osbx-oci-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("files/home/.cfg")).unwrap();
        std::fs::create_dir_all(d.join("files/workspace")).unwrap();
        std::fs::write(d.join("files/home/.cfg/a.json"), "{}").unwrap();
        std::fs::write(d.join("files/workspace/README"), "hi").unwrap();
        let a = pack_v2_layer(&d).unwrap();
        let b = pack_v2_layer(&d).unwrap();
        assert_eq!(sha256(&a), sha256(&b));
        let out = d.join("out");
        unpack_v2_layer(&a, &out).unwrap();
        assert_eq!(std::fs::read_to_string(out.join("files/home/.cfg/a.json")).unwrap(), "{}");
        assert_eq!(std::fs::read_to_string(out.join("files/workspace/README")).unwrap(), "hi");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn formats() {
        assert_eq!(kit_format(&json!({"artifactType": ART_V2})), Some(2));
        assert_eq!(kit_format(&json!({"config": {"mediaType": CFG_V2}})), Some(2));
        assert_eq!(kit_format(&json!({"layers": [{"mediaType": LAYER_V1}]})), Some(1));
        assert_eq!(kit_format(&json!({"config": {"mediaType": "application/vnd.oci.image.config.v1+json"}})), None);
    }
}
