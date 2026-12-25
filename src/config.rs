//! Stage 1 configuration: the MDM server's environment contract.
//!
//! Everything the check-in server, the enrollment profile, and
//! the APNs client need arrives through `BACCHETTA_MDM_*` variables,
//! resolved once into this struct. Resolution is strict where a
//! wrong value would be dangerous (the public URL must be HTTPS;
//! the bind address must parse) and explicit everywhere else:
//! an unset optional path means "not configured", and the code
//! that needs it says so with a typed error at use time rather
//! than discovering a default the operator never chose.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;

/// The topic used in enrollment profiles before a real push
/// certificate exists. It is shaped like a topic so profiles are
/// structurally valid, and it is obviously a placeholder: the
/// profile must be regenerated once the Owner's certificate
/// lands, and `STAGE1.md` says so.
pub const PLACEHOLDER_TOPIC: &str = "com.apple.mgmt.External.00000000-0000-0000-0000-000000000000";

#[derive(Debug)]
pub struct ConfigError {
    pub code: &'static str,
    pub message: String,
}

impl ConfigError {
    pub fn new(code: &'static str, message: impl Into<String>) -> ConfigError {
        ConfigError {
            code,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MdmConfig {
    /// The bacchetta home (holds inventory, MDM state, CA, keys).
    pub home: PathBuf,
    /// Public base URL devices use, e.g. `https://mdm.example:8443`.
    pub server_url: String,
    /// Socket address the MDM HTTP server binds.
    pub bind: SocketAddr,
    /// PEM paths for the server's TLS identity, when configured.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Dev/test escape hatch: serve plaintext on a loopback bind.
    /// Refused for any non-loopback bind, always.
    pub allow_plain_loopback: bool,
    /// APNs push certificate + key (PEM), once the Owner's
    /// certificate exists.
    pub push_cert: Option<PathBuf>,
    pub push_key: Option<PathBuf>,
    /// Topic override; when unset, the topic is read from the
    /// push certificate, and profiles fall back to the placeholder.
    pub topic: Option<String>,
    /// Operator-approval key file. When the file exists, the
    /// gate's verified channel is in force (see `approval`).
    pub approval_key_file: PathBuf,
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn env_string(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// The XDG config file (Owner ruling 2026-12-15: every estate
/// server reads a real config file):
/// `$XDG_CONFIG_HOME/bacchetta/bacchetta.toml`, falling back to
/// `~/.config/bacchetta/bacchetta.toml` when `XDG_CONFIG_HOME`
/// is unset or empty. Every environment variable keeps
/// precedence over the file; a missing file is the compiled
/// defaults — no new error. A present file that does not parse
/// is a config error, never a silent default. The file names
/// cert/key PATHS only; key material never enters it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Store home (under `BACCHETTA_HOME`).
    pub home: Option<PathBuf>,
    /// Curriculum artefact root (under `--root` and
    /// `BACCHETTA_CURRICULUM_ROOT`).
    pub curriculum_root: Option<PathBuf>,
    /// Operator-approval key file (under
    /// `BACCHETTA_APPROVAL_KEY_FILE`).
    pub approval_key_file: Option<PathBuf>,
    /// APNs push transport: `mock` or `curl` (under
    /// `BACCHETTA_MDM_PUSH_TRANSPORT`).
    pub push_transport: Option<String>,
    /// The `[mdm]` table: the `BACCHETTA_MDM_*` settings.
    #[serde(default)]
    pub mdm: FileMdm,
    /// The `[intune]` table: the `BACCHETTA_INTUNE_*` settings.
    #[serde(default)]
    pub intune: FileIntune,
}

/// The file's `[intune]` table. Fields mirror the
/// `BACCHETTA_INTUNE_*` environment contract one for one. The
/// client secret is named by PATH only, here as everywhere:
/// secret material never enters the config file.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileIntune {
    pub transport: Option<String>,
    pub tenant_id: Option<String>,
    pub client_id: Option<String>,
    pub client_secret_file: Option<PathBuf>,
    pub beta: Option<bool>,
}

/// The file's `[mdm]` table. Fields mirror the
/// `BACCHETTA_MDM_*` environment contract one for one.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileMdm {
    pub server_url: Option<String>,
    pub bind: Option<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub push_cert: Option<PathBuf>,
    pub push_key: Option<PathBuf>,
    pub topic: Option<String>,
    pub allow_plain_loopback: Option<bool>,
}

/// The config file's path, from explicit parts (testable).
fn file_config_path_from(
    xdg: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let base = match xdg {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(home?).join(".config"),
    };
    Some(base.join("bacchetta").join("bacchetta.toml"))
}

/// The config file's path under the live environment.
pub fn file_config_path() -> Option<PathBuf> {
    file_config_path_from(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

/// Load the config file once per process. The first load's
/// result (including an error) is cached; consumers that
/// cannot fail (the curriculum root, the push transport)
/// degrade to the defaults on a load error, and consumers
/// that can fail (`MdmConfig`, the store) surface it.
pub fn file_config() -> Result<&'static FileConfig, ConfigError> {
    static CACHE: OnceLock<Result<FileConfig, ConfigError>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let Some(path) = file_config_path() else {
                return Ok(FileConfig::default());
            };
            if !path.is_file() {
                return Ok(FileConfig::default());
            }
            let text = std::fs::read_to_string(&path).map_err(|e| {
                ConfigError::new(
                    "config_invalid",
                    format!("bacchetta config {}: {e}", path.display()),
                )
            })?;
            toml::from_str(&text).map_err(|e| {
                ConfigError::new(
                    "config_invalid",
                    format!("bacchetta config {}: {e}", path.display()),
                )
            })
        })
        .as_ref()
        .map_err(|e| ConfigError::new(e.code, e.message.clone()))
}

impl MdmConfig {
    /// Resolve from the environment. `home` is the already
    /// resolved bacchetta home (the inventory's directory).
    pub fn from_env(home: &Path) -> Result<MdmConfig, ConfigError> {
        let file = file_config()?;
        let server_url = env_string("BACCHETTA_MDM_SERVER_URL")
            .or_else(|| file.mdm.server_url.clone())
            .unwrap_or_else(|| "https://127.0.0.1:8443".to_string());
        if !server_url.starts_with("https://") || server_url.contains(char::is_whitespace) {
            return Err(ConfigError::new(
                "config_invalid",
                format!(
                    "BACCHETTA_MDM_SERVER_URL must be an https:// base URL, got {server_url:?}"
                ),
            ));
        }
        let server_url = server_url.trim_end_matches('/').to_string();
        let bind_raw = env_string("BACCHETTA_MDM_BIND")
            .or_else(|| file.mdm.bind.clone())
            .unwrap_or_else(|| "127.0.0.1:8443".to_string());
        let bind: SocketAddr = bind_raw.parse().map_err(|e| {
            ConfigError::new(
                "config_invalid",
                format!("BACCHETTA_MDM_BIND {bind_raw:?} is not a socket address: {e}"),
            )
        })?;
        let topic = env_string("BACCHETTA_MDM_TOPIC").or_else(|| file.mdm.topic.clone());
        if let Some(topic) = &topic
            && (!topic.starts_with("com.apple.mgmt.") || topic.len() > 128)
        {
            return Err(ConfigError::new(
                "config_invalid",
                format!("BACCHETTA_MDM_TOPIC {topic:?} is not shaped like an MDM topic"),
            ));
        }
        let approval_key_file = env_path("BACCHETTA_APPROVAL_KEY_FILE")
            .or_else(|| file.approval_key_file.clone())
            .unwrap_or_else(|| home.join("approval.key"));
        Ok(MdmConfig {
            home: home.to_path_buf(),
            server_url,
            bind,
            tls_cert: env_path("BACCHETTA_MDM_TLS_CERT")
                .or_else(|| file.mdm.tls_cert.clone()),
            tls_key: env_path("BACCHETTA_MDM_TLS_KEY")
                .or_else(|| file.mdm.tls_key.clone()),
            allow_plain_loopback: env_string("BACCHETTA_MDM_ALLOW_PLAIN_LOOPBACK")
                .map(|v| v == "1")
                .unwrap_or(file.mdm.allow_plain_loopback.unwrap_or(false)),
            push_cert: env_path("BACCHETTA_MDM_PUSH_CERT")
                .or_else(|| file.mdm.push_cert.clone()),
            push_key: env_path("BACCHETTA_MDM_PUSH_KEY")
                .or_else(|| file.mdm.push_key.clone()),
            topic,
            approval_key_file,
        })
    }

    /// A config for tests and in-process use: loopback, plaintext
    /// allowed, nothing optional configured.
    pub fn for_test(home: &Path, bind: SocketAddr) -> MdmConfig {
        MdmConfig {
            home: home.to_path_buf(),
            server_url: format!("https://{bind}"),
            bind,
            tls_cert: None,
            tls_key: None,
            allow_plain_loopback: true,
            push_cert: None,
            push_key: None,
            topic: None,
            approval_key_file: home.join("approval.key"),
        }
    }

    /// The topic profiles are generated with: the override, or
    /// the placeholder until a certificate supplies the real one.
    /// (When a push certificate is configured, the MCP push path
    /// reads the topic from the certificate itself and refuses a
    /// mismatch with the override; profiles are a pre-cert
    /// artifact and use this value.)
    pub fn profile_topic(&self) -> String {
        self.topic
            .clone()
            .unwrap_or_else(|| PLACEHOLDER_TOPIC.to_string())
    }

    pub fn checkin_url(&self, session_token: &str) -> String {
        format!("{}/mdm/checkin?session={session_token}", self.server_url)
    }

    pub fn enroll_url(&self, session_token: &str) -> String {
        format!("{}/enroll?session={session_token}", self.server_url)
    }

    pub fn server_endpoint_url(&self) -> String {
        format!("{}/mdm/server", self.server_url)
    }

    pub fn scep_url(&self) -> String {
        format!("{}/scep", self.server_url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_shapes_urls_and_placeholder_topic() {
        let home = PathBuf::from("/tmp/bacchetta-config-test");
        let bind: SocketAddr = "127.0.0.1:18443".parse().expect("addr");
        let config = MdmConfig::for_test(&home, bind);
        assert_eq!(config.profile_topic(), PLACEHOLDER_TOPIC);
        assert_eq!(
            config.checkin_url("tok123"),
            "https://127.0.0.1:18443/mdm/checkin?session=tok123"
        );
        assert_eq!(
            config.server_endpoint_url(),
            "https://127.0.0.1:18443/mdm/server"
        );
        assert_eq!(config.scep_url(), "https://127.0.0.1:18443/scep");
    }
}

#[cfg(test)]
mod file_config_tests {
    use super::*;

    #[test]
    fn file_path_prefers_xdg_then_home() {
        assert_eq!(
            file_config_path_from(Some("/tmp/xdg".into()), Some("/home/op".into())),
            Some(PathBuf::from("/tmp/xdg/bacchetta/bacchetta.toml"))
        );
        assert_eq!(
            file_config_path_from(Some("".into()), Some("/home/op".into())),
            Some(PathBuf::from("/home/op/.config/bacchetta/bacchetta.toml"))
        );
        assert_eq!(file_config_path_from(None, None), None);
    }

    #[test]
    fn file_parses_full_shape_and_rejects_unknown_keys() {
        let text = "home = \"/srv/bacchetta\"\npush_transport = \"mock\"\n[mdm]\nserver_url = \"https://mdm.example:8443\"\nallow_plain_loopback = true\n";
        let cfg: FileConfig = toml::from_str(text).expect("parse");
        assert_eq!(cfg.home, Some(PathBuf::from("/srv/bacchetta")));
        assert_eq!(cfg.push_transport.as_deref(), Some("mock"));
        assert_eq!(cfg.mdm.allow_plain_loopback, Some(true));
        assert!(toml::from_str::<FileConfig>("bogus = 1").is_err());
    }
}
