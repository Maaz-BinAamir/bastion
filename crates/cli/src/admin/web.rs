use super::*;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use service::Service;
type App = Arc<Mutex<Service>>;
impl Service {
    pub fn authenticate(&mut self, password: &str) -> bool {
        if self.retry.is_some_and(|t| t > Instant::now()) {
            return false;
        }
        self.retry = Some(Instant::now() + Duration::from_secs(1));
        let ok = PasswordHash::new(&self.password).is_ok_and(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        });
        if ok {
            self.retry = None
        }
        ok
    }
    fn browser(&mut self, h: HeaderMap, q: &V) -> Result<V> {
        let d = self.settings.dashboard.as_ref().context("disabled")?;
        let host = format!("{}:{}", d.host, d.port);
        ensure!(
            h.get("host").is_some_and(|v| v == host.as_str())
                && h.get("origin")
                    .is_some_and(|v| v == format!("http://{host}").as_str()),
            "unauthorized origin"
        );
        if q["op"] == "login" {
            ensure!(self.authenticate(field(q, "password")?), "unauthorized");
            let key = token();
            let csrf = token();
            self.session = Some((key.clone(), csrf.clone(), Instant::now()));
            return Ok(json!({"session":key,"csrf":csrf}));
        }
        let (key, csrf, start) = self.session.as_ref().context("unauthorized")?;
        ensure!(
            start.elapsed().as_secs() < 1800
                && h.get("x-session").is_some_and(|v| v == key.as_str())
                && h.get("x-csrf").is_some_and(|v| v == csrf.as_str()),
            "unauthorized session"
        );
        if q["op"] == "logout" {
            self.session = None;
            return Ok(json!({}));
        }
        self.handle("dashboard", q)
    }
}
fn reply(result: Result<V>) -> V {
    result.unwrap_or_else(|e| {
        let error = format!("{e:#}");
        let code = [
            "unauthorized",
            "storage",
            "stale",
            "assertion",
            "regression",
        ]
        .into_iter()
        .find(|s| error.contains(s))
        .unwrap_or("invalid");
        json!({"error":error,"code":code,"operation":token()})
    })
}
async fn api(State(app): State<App>, h: HeaderMap, Json(q): Json<V>) -> Response {
    let Ok(mut service) = app.try_lock() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"busy"})),
        )
            .into_response();
    };
    let r = reply(service.browser(h, &q));
    let code = if r["code"] == "unauthorized" {
        StatusCode::UNAUTHORIZED
    } else if r.get("error").is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    (code, [("cache-control", "no-store")], Json(r)).into_response()
}
async fn index() -> impl IntoResponse {
    (
        [
            ("cache-control", "no-store"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            (
                "content-security-policy",
                "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
            ),
        ],
        Html(include_str!("../../../../dashboard/build/index.html")),
    )
}
pub fn manage(dir: PathBuf, socket: PathBuf, setup: bool, settings: Settings) -> Result<()> {
    let uid = geteuid().as_raw();
    ensure!(uid != 0, "management requires an unprivileged account");
    let _lock = private(&dir)?;
    let path = dir.join("admin.phc");
    let db = dir.join("admin.sqlite");
    if setup {
        ensure!(!db.exists() && !path.exists(), "already initialized");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let pass = line.trim_end();
        ensure!((12..=256).contains(&pass.len()), "use 12 to 256 bytes");
        fs::write(
            &path,
            Argon2::default()
                .hash_password(pass.as_bytes(), &SaltString::generate(&mut OsRng))?
                .to_string(),
        )?;
    }
    let addr = settings
        .dashboard
        .as_ref()
        .filter(|d| d.enabled)
        .map(|d| (d.host, d.port));
    let service = Service {
        socket,
        db,
        password: fs::read_to_string(path)?,
        settings,
        gap: false,
        unwritten: 0,
        session: None,
        retry: None,
    };
    if setup {
        service.init()?
    }
    let app = Arc::new(Mutex::new(service));
    let listener = listen(&dir.join("admin.sock"), uid)?;
    let cli = app.clone();
    thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let _ = incoming(s, uid, |v| {
                let mut service = cli.lock().map_err(|_| anyhow!("service unavailable"))?;
                Ok(reply(service.handle(&format!("uid {uid}"), &v)))
            });
        }
    });
    let worker = app.clone();
    thread::spawn(move || {
        loop {
            if let Ok(mut s) = worker.lock()
                && s.collect().is_err()
            {
                s.gap = true;
            }
            thread::sleep(Duration::from_millis(500));
        }
    });
    if let Some(address) = addr {
        tokio::runtime::Runtime::new()?.block_on(async move {
            let routes = Router::new()
                .route("/", get(index))
                .route("/api/v1", post(api))
                .layer(DefaultBodyLimit::max(2 << 20))
                .with_state(app);
            axum::serve(tokio::net::TcpListener::bind(address).await?, routes).await
        })?;
    } else {
        loop {
            thread::park()
        }
    }
    Ok(())
}
