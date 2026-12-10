use crate::common::{get_arg, get_arg_opt};
use super::generator::GeneratorConfig;
use std::path::PathBuf;

/// How long a login stays valid without being used.
pub(crate) const SESSION_TTL_SECS: i64 = 90 * 24 * 3600;

#[derive(Clone, Debug)]
pub(crate) struct OidcConfig {
    /// Shown on the client's "Continue with ..." button and echoed back as `op`.
    pub(crate) name: String,
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
    pub(crate) scopes: String,
    /// Create a local account the first time somebody signs in.
    pub(crate) auto_register: bool,
    /// When set, membership of this role at the provider decides who is an admin.
    pub(crate) admin_role: String,
}

#[derive(Clone, Debug)]
pub(crate) struct Config {
    /// Port of the HTTP API and the web console.
    pub(crate) api_port: u16,
    /// Externally visible origin, e.g. `https://desk.example.com`. No trailing slash.
    pub(crate) public_url: String,
    /// Directory holding the built web console.
    pub(crate) web_dir: PathBuf,
    pub(crate) oidc: Option<OidcConfig>,
    /// A city database in MaxMind's format, for picking the nearest relay.
    pub(crate) geoip_db: String,
    /// The public key clients are given; hbbs writes it into its working directory.
    pub(crate) key_file: PathBuf,
    /// Where custom clients are built, when set up.
    pub(crate) generator: Option<GeneratorConfig>,
}

fn first_arg(names: &[&str]) -> String {
    for name in names {
        if let Some(v) = get_arg_opt(name) {
            let v = v.trim().to_owned();
            if !v.is_empty() {
                return v;
            }
        }
    }
    String::new()
}

fn is_yes(value: &str, default: bool) -> bool {
    match value.trim().to_uppercase().as_str() {
        "" => default,
        "Y" | "YES" | "1" | "TRUE" | "ON" => true,
        _ => false,
    }
}

fn trim_slash(value: &str) -> String {
    value.trim().trim_end_matches('/').to_owned()
}

impl Config {
    pub(crate) fn load(rendezvous_port: i32) -> Self {
        let api_port = get_arg("API_PORT")
            .parse::<u16>()
            .ok()
            .filter(|x| *x > 0)
            .unwrap_or((rendezvous_port - 2).clamp(1, u16::MAX as i32) as u16);
        let web_dir = first_arg(&["WEB_DIR"]);
        let web_dir = if web_dir.is_empty() {
            PathBuf::from("./web/dist")
        } else {
            PathBuf::from(web_dir)
        };
        Self {
            api_port,
            public_url: trim_slash(&get_arg("PUBLIC_URL")),
            web_dir,
            oidc: Self::load_oidc(),
            geoip_db: first_arg(&["GEOIP_DB"]),
            key_file: PathBuf::from("id_ed25519.pub"),
            generator: Self::load_generator(),
        }
    }

    /// GENERATOR_REPO (owner/name of the client fork) and GENERATOR_TOKEN (a token that may run
    /// its Actions and set its secrets) turn the custom client generator on.
    fn load_generator() -> Option<GeneratorConfig> {
        let repo = first_arg(&["GENERATOR_REPO"]);
        let token = first_arg(&["GENERATOR_TOKEN"]);
        if repo.is_empty() || token.is_empty() {
            return None;
        }
        let git_ref = first_arg(&["GENERATOR_REF"]);
        let workflow = first_arg(&["GENERATOR_WORKFLOW"]);
        let proxy = first_arg(&["GENERATOR_PROXY"]);
        if !proxy.is_empty() && reqwest::Proxy::all(proxy.as_str()).is_err() {
            hbb_common::log::error!("GENERATOR_PROXY is not a valid proxy address; client builds will fail");
        }
        let db = super::db::default_db_path();
        let dir = match std::path::Path::new(&db).parent() {
            Some(p) if !p.as_os_str().is_empty() => p.join("generator"),
            _ => PathBuf::from("generator"),
        };
        Some(GeneratorConfig {
            repo,
            token,
            git_ref: if git_ref.is_empty() { "yu-desk".to_owned() } else { git_ref },
            workflow: if workflow.is_empty() { "yu-desk-build.yml".to_owned() } else { workflow },
            api: "https://api.github.com".to_owned(),
            dir,
            poll: std::time::Duration::from_secs(60),
            proxy: if proxy.is_empty() { None } else { Some(proxy) },
        })
    }

    fn load_oidc() -> Option<OidcConfig> {
        // LOGTO_* are shorthands: a Logto endpoint serves OIDC under `/oidc`.
        let mut issuer = trim_slash(&first_arg(&["OIDC_ISSUER"]));
        if issuer.is_empty() {
            let endpoint = trim_slash(&first_arg(&["LOGTO_ENDPOINT"]));
            if !endpoint.is_empty() {
                issuer = if endpoint.ends_with("/oidc") {
                    endpoint
                } else {
                    format!("{endpoint}/oidc")
                };
            }
        }
        let client_id = first_arg(&["OIDC_CLIENT_ID", "LOGTO_APP_ID"]);
        let client_secret = first_arg(&["OIDC_CLIENT_SECRET", "LOGTO_APP_SECRET"]);
        if issuer.is_empty() || client_id.is_empty() || client_secret.is_empty() {
            return None;
        }
        let admin_role = first_arg(&["OIDC_ADMIN_ROLE"]);
        let mut scopes = first_arg(&["OIDC_SCOPES"]);
        if scopes.is_empty() {
            scopes = "openid profile email".to_owned();
            if !admin_role.is_empty() {
                scopes.push_str(" roles");
            }
        }
        let mut name = first_arg(&["OIDC_NAME"]);
        if name.is_empty() {
            name = "Logto".to_owned();
        }
        Some(OidcConfig {
            name,
            issuer,
            client_id,
            client_secret,
            scopes,
            auto_register: is_yes(&get_arg("OIDC_AUTO_REGISTER"), true),
            admin_role,
        })
    }
}
