use std::{
    fs::{self, File, OpenOptions},
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    path::PathBuf,
};

use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
use x509_parser::parse_x509_certificate;

use crate::{PROTOCOL, WT_PATH, backend::Kind};

const PREFIX: &str = "4o2drive1_";
const DEFAULT_ORIGINS: [&str; 4] = [
    "https://4o2.org",
    "https://yunongdai2005.github.io",
    "http://localhost:*",
    "http://127.0.0.1:*",
];

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PairingBundle {
    pub protocol: String,
    pub device_id: String,
    pub device_name: String,
    pub http_loopback_url: String,
    pub https_url: Option<String>,
    pub webtransport_url: String,
    pub cert_sha256_base64: String,
    pub cert_expires_at: String,
    pub token: String,
    pub allowed_origins: Vec<String>,
}

impl PairingBundle {
    pub fn code(&self) -> Result<String> {
        Ok(format!(
            "{PREFIX}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(self)?)
        ))
    }

    pub fn allows(&self, origin: &str) -> bool {
        self.allowed_origins
            .iter()
            .any(|rule| matches_origin(rule, origin))
    }
}

pub fn parse_pairing_code(code: &str) -> Result<PairingBundle> {
    let bytes = URL_SAFE_NO_PAD.decode(
        code.strip_prefix(PREFIX)
            .context("invalid pairing prefix")?,
    )?;
    let bundle: PairingBundle = serde_json::from_slice(&bytes)?;
    ensure!(
        bundle.protocol == PROTOCOL && STANDARD.decode(&bundle.cert_sha256_base64)?.len() == 32,
        "invalid pairing bundle"
    );
    Ok(bundle)
}

// Validate rules when configuring. At request time compare serialized origins
// directly, so URL normalization cannot turn a path or userinfo into a match.
fn valid_origin(rule: &str) -> bool {
    let origin = rule.strip_suffix(":*").unwrap_or(rule);
    let Ok(url) = reqwest::Url::parse(origin) else {
        return false;
    };
    matches!(url.scheme(), "https" | "http")
        && !origin.contains('*')
        && url.origin().ascii_serialization() == origin
        && (!rule.ends_with(":*") || url.port().is_none())
}

fn matches_origin(rule: &str, origin: &str) -> bool {
    let Some(base) = rule.strip_suffix(":*") else {
        return rule == origin;
    };
    origin == base
        || origin
            .strip_prefix(base)
            .and_then(|s| s.strip_prefix(':'))
            .is_some_and(|port| {
                port.bytes().all(|c| c.is_ascii_digit()) && port.parse::<u16>().is_ok()
            })
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Config {
    pub device_name: String,
    pub allowed_origins: Vec<String>,
    pub lan_ip: Option<Ipv4Addr>,
    pub http_bind: SocketAddr,
    pub wt_bind: SocketAddr,
    pub https_bind: Option<SocketAddr>,
    pub https_host: Option<String>,
    pub https_cert: Option<PathBuf>,
    pub https_key: Option<PathBuf>,
    pub backend: Kind,
    pub upstream_url: String,
    pub model: String,
    pub max_concurrency: usize,
    #[serde(default)]
    pub trust_local_compat: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            device_name: "4O2 Drive".into(),
            allowed_origins: DEFAULT_ORIGINS.map(String::from).into(),
            lan_ip: None,
            http_bind: ([127, 0, 0, 1], 14402).into(),
            wt_bind: ([0, 0, 0, 0], 14403).into(),
            https_bind: None,
            https_host: None,
            https_cert: None,
            https_key: None,
            backend: Kind::Ollama,
            upstream_url: Kind::Ollama.default_url().into(),
            model: "qwen2.5:7b".into(),
            max_concurrency: 2,
            trust_local_compat: false,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.http_bind.ip().is_loopback(),
            "plain HTTP requires a loopback address"
        );
        ensure!(
            !self.device_name.trim().is_empty() && !self.model.trim().is_empty(),
            "empty name or model"
        );
        ensure!(
            self.allowed_origins.iter().all(|s| valid_origin(s)),
            "expected a serialized HTTP(S) origin, optionally ending in :*"
        );
        ensure!(
            (1..=1024).contains(&self.max_concurrency),
            "max-concurrency must be 1..1024"
        );
        ensure!(
            self.https_cert.is_some() == self.https_key.is_some()
                && (self.https_cert.is_none() || self.https_bind.is_some()),
            "provide --https-bind, --https-cert and --https-key together"
        );
        if let Some(host) = &self.https_host {
            ensure!(
                self.https_cert.is_some()
                    && !host.is_empty()
                    && !host.contains(':')
                    && valid_origin(&format!("https://{host}")),
                "expected an HTTPS certificate and a DNS hostname"
            );
        }
        if let Some(ip) = self.lan_ip {
            ensure!(
                !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
                "invalid LAN IP"
            );
        }
        Ok(())
    }
}

fn detect_ip() -> Ipv4Addr {
    // Ask the kernel for the source address of a route. No packets are sent.
    let local = || -> Option<Ipv4Addr> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        socket.connect(("192.168.1.1", 80)).ok()?;
        match socket.local_addr().ok()?.ip() {
            IpAddr::V4(ip) if ip.is_private() || ip.is_link_local() => Some(ip),
            _ => None,
        }
    };
    local().unwrap_or(Ipv4Addr::LOCALHOST)
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("secure random unavailable"))?;
    Ok(bytes)
}

#[derive(Serialize, Deserialize)]
pub struct State {
    pub config: Config,
    device_id: String,
    token: String,
    address: Ipv4Addr,
    sans: Vec<String>,
    cert: String,
    key: String,
}

impl State {
    pub fn new() -> Result<Self> {
        Ok(Self {
            config: Config::default(),
            device_id: format!("drv_{:016x}", u64::from_be_bytes(random()?)),
            token: format!("drv_tok_{}", URL_SAFE_NO_PAD.encode(random::<32>()?)),
            address: Ipv4Addr::LOCALHOST,
            sans: Vec::new(),
            cert: String::new(),
            key: String::new(),
        })
    }

    pub fn identity(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok((STANDARD.decode(&self.cert)?, STANDARD.decode(&self.key)?))
    }

    fn validity(&self) -> Result<(i64, i64)> {
        let bytes = STANDARD.decode(&self.cert)?;
        let (_, cert) =
            parse_x509_certificate(&bytes).map_err(|_| anyhow::anyhow!("invalid certificate"))?;
        let key = KeyPair::try_from(STANDARD.decode(&self.key)?)?;
        ensure!(
            key.public_key_raw() == cert.public_key().subject_public_key.data.as_ref(),
            "certificate key mismatch"
        );
        let validity = cert.validity();
        Ok((
            validity.not_before.timestamp(),
            validity.not_after.timestamp(),
        ))
    }

    pub fn refresh(&mut self, now: OffsetDateTime) -> Result<()> {
        let c = &self.config;
        self.address = c.lan_ip.unwrap_or_else(detect_ip);
        let mut sans = vec![
            "localhost".to_owned(),
            "127.0.0.1".into(),
            "::1".into(),
            self.address.to_string(),
        ];
        for addr in [Some(c.http_bind), Some(c.wt_bind), c.https_bind]
            .into_iter()
            .flatten()
        {
            if !addr.ip().is_unspecified() {
                sans.push(addr.ip().to_string());
            }
        }
        sans.sort();
        sans.dedup();
        if self.sans == sans
            && self.validity().is_ok_and(|(start, end)| {
                start <= now.unix_timestamp()
                    && end - start <= 14 * 86400
                    && end - now.unix_timestamp() >= 48 * 3600
            })
        {
            return Ok(());
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(sans.clone())?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "4O2 Drive");
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(13);
        self.cert = STANDARD.encode(params.self_signed(&key)?.der());
        self.key = STANDARD.encode(key.serialize_der());
        self.sans = sans;
        Ok(())
    }

    pub fn advertise(&mut self, ip: Ipv4Addr) -> Result<()> {
        ensure!(
            self.sans.contains(&ip.to_string()),
            "stop serve before adding a new certificate address"
        );
        self.address = ip;
        Ok(())
    }

    pub fn bundle(&self) -> Result<PairingBundle> {
        let c = &self.config;
        let advertised = |mut addr: SocketAddr| {
            if addr.ip().is_unspecified() {
                addr.set_ip(self.address.into());
            }
            addr
        };
        let der = STANDARD.decode(&self.cert)?;
        Ok(PairingBundle {
            protocol: PROTOCOL.into(),
            device_id: self.device_id.clone(),
            device_name: c.device_name.clone(),
            http_loopback_url: format!("http://{}", c.http_bind),
            https_url: c.https_bind.map(|addr| match &c.https_host {
                Some(host) => format!("https://{host}:{}", addr.port()),
                None => format!("https://{}", advertised(addr)),
            }),
            webtransport_url: format!("https://{}{WT_PATH}", advertised(c.wt_bind)),
            cert_sha256_base64: STANDARD.encode(digest::digest(&digest::SHA256, &der)),
            cert_expires_at: OffsetDateTime::from_unix_timestamp(self.validity()?.1)?
                .format(&Rfc3339)?,
            token: self.token.clone(),
            allowed_origins: c.allowed_origins.clone(),
        })
    }
}

// A running server holds the writer lock. Pair and doctor may still read
// its atomic snapshot, but cannot inadvertently replace its live pin.
pub struct Store {
    dir: PathBuf,
    _lock: File,
    pub writable: bool,
}

impl Store {
    pub fn open(dir: Option<PathBuf>) -> Result<Self> {
        let dir = match dir {
            Some(dir) => dir,
            None => std::env::home_dir()
                .context("specify --state-dir")?
                .join(".config/4o2-drive"),
        };
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(dir.join("state.lock"))?;
        let writable = match lock.try_lock() {
            Ok(()) => true,
            Err(fs::TryLockError::WouldBlock) => false,
            Err(fs::TryLockError::Error(error)) => return Err(error.into()),
        };
        Ok(Self {
            dir,
            _lock: lock,
            writable,
        })
    }

    pub fn load(&self) -> Result<State> {
        let path = self.dir.join("state.json");
        if !path.try_exists()? {
            if !self.writable {
                bail!("device starting, retry shortly");
            }
            return State::new();
        }
        let file = File::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                file.metadata()?.permissions().mode() & 0o077 == 0,
                "state.json must be private (chmod 600)"
            );
        }
        let state: State = serde_json::from_reader(file)?;
        ensure!(
            state
                .token
                .strip_prefix("drv_tok_")
                .is_some_and(|s| URL_SAFE_NO_PAD
                    .decode(s)
                    .is_ok_and(|bytes| bytes.len() == 32)),
            "invalid device token"
        );
        Ok(state)
    }

    pub fn save(&self, state: &State) -> Result<()> {
        ensure!(self.writable, "stop serve before changing configuration");
        let mut file = tempfile::Builder::new()
            .prefix(".state-")
            .tempfile_in(&self.dir)?;
        serde_json::to_writer(&mut file, state)?;
        file.as_file().sync_all()?;
        file.persist(self.dir.join("state.json"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::{extensions::GeneralName, x509::X509Version};

    fn device() -> State {
        let mut state = State::new().unwrap();
        state.config.device_name = "客厅 🦀".into();
        state.config.lan_ip = Some(Ipv4Addr::new(192, 168, 0, 9));
        state.refresh(OffsetDateTime::now_utc()).unwrap();
        state
    }

    #[test]
    fn leaf_is_v3_p256_and_pinned_over_full_der() {
        let state = device();
        let (der, key) = state.identity().unwrap();
        let (rest, leaf) = parse_x509_certificate(&der).unwrap();
        assert!(rest.is_empty());
        assert_eq!(leaf.version(), X509Version::V3);
        assert_eq!(leaf.subject(), leaf.issuer());
        assert_eq!(
            leaf.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.10045.4.3.2"
        );
        let public = leaf.public_key();
        assert_eq!(
            public
                .algorithm
                .parameters
                .as_ref()
                .unwrap()
                .as_oid()
                .unwrap()
                .to_id_string(),
            "1.2.840.10045.3.1.7"
        );
        assert_eq!(
            public.subject_public_key.data.as_ref(),
            KeyPair::try_from(key).unwrap().public_key_raw()
        );
        let names = &leaf
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names;
        assert!(names.contains(&GeneralName::DNSName("localhost")));
        for addr in [
            &[127, 0, 0, 1][..],
            &[192, 168, 0, 9],
            &std::net::Ipv6Addr::LOCALHOST.octets(),
        ] {
            assert!(names.contains(&GeneralName::IPAddress(addr)));
        }
        let pin = STANDARD
            .decode(state.bundle().unwrap().cert_sha256_base64)
            .unwrap();
        assert_eq!(pin.len(), 32);
        assert_eq!(pin, digest::digest(&digest::SHA256, &der).as_ref());
    }

    #[test]
    fn exact_lifetime_and_rotation_preserve_device() {
        let mut state = State::new().unwrap();
        state.config.lan_ip = Some(Ipv4Addr::LOCALHOST);
        let now = OffsetDateTime::from_unix_timestamp(1800000000).unwrap();
        state.refresh(now).unwrap();
        let (start, end) = state.validity().unwrap();
        assert_eq!(start, now.unix_timestamp() - 300);
        assert_eq!(end, now.unix_timestamp() + 13 * 86400);
        assert!(end - start <= 14 * 86400);
        let old = state.bundle().unwrap();
        state.refresh(now + Duration::days(11)).unwrap();
        assert!(old == state.bundle().unwrap());
        state
            .refresh(now + Duration::days(11) + Duration::seconds(1))
            .unwrap();
        let new = state.bundle().unwrap();
        assert_ne!(old.cert_sha256_base64, new.cert_sha256_base64);
        assert_eq!(old.device_id, new.device_id);
        assert!(old.token == new.token);
    }

    #[test]
    fn compact_code_is_minified_utf8_and_roundtrips() {
        let b = device().bundle().unwrap();
        assert_eq!(b.device_id.len(), 20);
        assert!(u64::from_str_radix(b.device_id.strip_prefix("drv_").unwrap(), 16).is_ok());
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(b.token.strip_prefix("drv_tok_").unwrap())
                .unwrap()
                .len(),
            32
        );
        assert_eq!(b.webtransport_url, "https://192.168.0.9:14403/4o2-drive/v1");
        assert_eq!(b.http_loopback_url, "http://127.0.0.1:14402");
        assert!(b.https_url.is_none());
        assert_eq!(b.allowed_origins, DEFAULT_ORIGINS);
        let code = b.code().unwrap();
        assert!(!code.contains(['+', '/', '=']));
        let bytes = URL_SAFE_NO_PAD
            .decode(code.strip_prefix("4o2drive1_").unwrap())
            .unwrap();
        assert!(bytes == serde_json::to_vec(&b).unwrap());
        assert!(b == parse_pairing_code(&code).unwrap());
        assert!(parse_pairing_code(&code[1..]).is_err());
        assert!(parse_pairing_code("4o2drive1_???").is_err());
    }

    #[test]
    fn origin_rules_are_anchored() {
        let b = device().bundle().unwrap();
        for good in [
            "https://4o2.org",
            "http://localhost",
            "http://127.0.0.1:1234",
        ] {
            assert!(b.allows(good));
        }
        for bad in [
            "null",
            "*",
            "http://localhost.evil",
            "http://localhost:3000/path",
            "https://4o2.org.evil",
            "http://localhost:99999",
            "https://localhost:3000",
            "http://localhost:@evil",
            "http://localhost:+1",
        ] {
            assert!(!b.allows(bad));
        }
        assert!(valid_origin("https://game.example:8080"));
        for bad in [
            "*",
            "https://*.org",
            "https://4o2.org/foo",
            "http://name@host",
            "null",
        ] {
            assert!(!valid_origin(bad));
        }
    }
}
