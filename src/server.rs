use std::{convert::Infallible, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{AUTHORIZATION, CONTENT_TYPE, ORIGIN, VARY},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Semaphore, watch},
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        sign::{CertifiedKey, SingleCertAndKey},
    },
};
use wtransport::{
    Endpoint, Identity, RecvStream, SendStream, ServerConfig,
    endpoint::{IncomingSession, endpoint_side::Server},
    tls::{Certificate, CertificateChain, PrivateKey},
};

use crate::{
    Drive, Error, WT_PATH,
    backend::Backend,
    state::{Config, State, Store},
};

const MAX_BODY: usize = 256 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(10);
type Reply = Response<Full<Bytes>>;

fn reply(result: Result<Value, Error>) -> Reply {
    let (status, value) = match result {
        Ok(value) => (StatusCode::OK, value),
        Err(error) => error.reply(),
    };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(value.to_string())))
        .unwrap()
}

async fn read_body(body: Incoming) -> Result<Bytes, Error> {
    Ok(
        timeout(READ_TIMEOUT, Limited::new(body, MAX_BODY).collect())
            .await
            .map_err(|_| Error::BadRequest)?
            .map_err(|_| Error::BadRequest)?
            .to_bytes(),
    )
}

async fn handle_http(req: Request<Incoming>, drive: &Drive) -> Result<Value, Error> {
    let (parts, body) = req.into_parts();
    let auth = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if parts.headers.get_all(AUTHORIZATION).iter().count() > 1 {
        return Err(Error::Unauthorized);
    }
    let state = drive.authenticate(auth).await?;
    let bytes = read_body(body).await?;
    match (parts.method, parts.uri.path()) {
        (Method::GET, "/v1/status") => drive.status(&state).await,
        (Method::POST, "/v1/run") => {
            drive
                .run(serde_json::from_slice(&bytes).map_err(|_| Error::BadRequest)?)
                .await
        }
        _ => Err(Error::NotFound),
    }
}

async fn http(req: Request<Incoming>, drive: Arc<Drive>) -> Result<Reply, Infallible> {
    let origin = req.headers().get(ORIGIN).cloned();
    if let Some(origin) = &origin
        && (req.headers().get_all(ORIGIN).iter().count() != 1
            || !origin.to_str().is_ok_and(|s| drive.config.allows(s)))
    {
        return Ok(reply(Err(Error::OriginDenied)));
    }
    let mut response = if req.method() == Method::OPTIONS {
        if let Err(error) = read_body(req.into_body()).await {
            return Ok(reply(Err(error)));
        }
        Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header("access-control-allow-methods", "GET, POST, OPTIONS")
            .header(
                "access-control-allow-headers",
                "Authorization, Content-Type",
            )
            .header("access-control-allow-private-network", "true")
            .header("access-control-max-age", "600")
            .body(Full::default())
            .unwrap()
    } else {
        reply(handle_http(req, &drive).await)
    };
    response
        .headers_mut()
        .insert(VARY, "Origin".parse().unwrap());
    if let Some(origin) = origin {
        response
            .headers_mut()
            .insert("access-control-allow-origin", origin);
    }
    Ok(response)
}

async fn serve_http(io: impl AsyncRead + AsyncWrite + Unpin, drive: Arc<Drive>) {
    let handler = service_fn(move |req| http(req, drive.clone()));
    // Hyper drops the pending service future on TCP EOF with half_close off.
    let _ = http1::Builder::new()
        .half_close(false)
        .timer(TokioTimer::new())
        .header_read_timeout(READ_TIMEOUT)
        .serve_connection(TokioIo::new(io), handler)
        .await;
}

async fn rest(
    listener: TcpListener,
    tls: Option<watch::Receiver<TlsAcceptor>>,
    drive: Arc<Drive>,
) -> Result<()> {
    let slots = Arc::new(Semaphore::new(128));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let (stream, _) = listener.accept().await?;
        let drive = drive.clone();
        let tls = tls.as_ref().map(|rx| rx.borrow().clone());
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(tls) = tls {
                if let Ok(Ok(stream)) = timeout(READ_TIMEOUT, tls.accept(stream)).await {
                    serve_http(stream, drive).await;
                }
            } else {
                serve_http(stream, drive).await;
            }
        });
    }
}

async fn read_request(mut recv: RecvStream) -> Result<Value, Error> {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    while let Some(n) = recv.read(&mut buf).await.map_err(|_| Error::BadRequest)? {
        if bytes.len() + n > MAX_BODY {
            return Err(Error::BadRequest);
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::BadRequest)
}

async fn dispatch(recv: RecvStream, drive: &Drive) -> Result<Value, Error> {
    let message = timeout(READ_TIMEOUT, read_request(recv))
        .await
        .map_err(|_| Error::BadRequest)??;
    let state = drive.authenticate(message["token"].as_str()).await?;
    match message["op"].as_str() {
        Some("status") => drive.status(&state).await,
        Some("run") => {
            drive
                .run(serde_json::from_value(message).map_err(|_| Error::BadRequest)?)
                .await
        }
        _ => Err(Error::BadRequest),
    }
}

async fn stream(mut send: SendStream, recv: RecvStream, drive: Arc<Drive>) {
    // A request FIN is normal framing. STOP_SENDING or connection loss on
    // the reply direction means the reader is gone and must cancel dispatch.
    let result = tokio::select! {
        biased;
        _ = send.stopped() => return,
        result = dispatch(recv,&drive) => result,
    };
    let value = result.unwrap_or_else(|error| {
        let (status, mut body) = error.reply();
        body["status"] = status.as_u16().into();
        body
    });
    let _ = timeout(READ_TIMEOUT, async {
        send.write_all(value.to_string().as_bytes()).await?;
        send.finish().await
    })
    .await;
}

async fn session(
    incoming: IncomingSession,
    drive: Arc<Drive>,
    streams: Arc<Semaphore>,
) -> Result<()> {
    let request = timeout(READ_TIMEOUT, async { incoming.await }).await??;
    if request.path() != WT_PATH {
        request.not_found().await;
        return Ok(());
    }
    if request
        .origin()
        .is_some_and(|origin| !drive.config.allows(origin))
    {
        request.forbidden().await;
        return Ok(());
    }
    let connection = request.accept().await?;
    while let Ok((send, recv)) = connection.accept_bi().await {
        let permit = streams.clone().acquire_owned().await?;
        let drive = drive.clone();
        tokio::spawn(async move {
            let _permit = permit;
            stream(send, recv, drive).await;
        });
    }
    Ok(())
}

fn identity(state: &State) -> Result<Identity> {
    let (der, key) = state.identity()?;
    Ok(Identity::new(
        CertificateChain::single(Certificate::from_der(der)?),
        PrivateKey::from_der_pkcs8(key),
    ))
}

fn quic_config(config: &Config, identity: Identity) -> ServerConfig {
    ServerConfig::builder()
        .with_bind_address(config.wt_bind)
        .with_identity(identity)
        .keep_alive_interval(Some(Duration::from_secs(8)))
        .build()
}

fn https_acceptor(c: &Config, identity: Identity) -> Result<TlsAcceptor> {
    let mut tls = wtransport::tls::server::build_default_tls_config(identity);
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    if let (Some(cert), Some(key)) = (&c.https_cert, &c.https_key) {
        let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(key)?;
        let signed = CertifiedKey::from_der(chain, key, tls.crypto_provider())?;
        tls.cert_resolver = Arc::new(SingleCertAndKey::from(signed));
    }
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

fn pairing_notice() {
    eprintln!(
        "Device certificate rotated. Run 4o2-drive pair and re-pair pinned WebTransport clients before reconnecting."
    );
}

fn maintain(
    drive: &Drive,
    wt: &Endpoint<Server>,
    https: Option<&watch::Sender<TlsAcceptor>>,
) -> Result<()> {
    // Re-read under the same lock as pair and rotate-token. Never overwrite a
    // newer token with the one that was current at server startup.
    let _update = drive.store.lock_updates()?;
    let mut state = drive.store.load()?;
    ensure!(
        state.device_id == drive.device_id && state.config == drive.config,
        "device state changed during serve"
    );
    if !state.maintain(OffsetDateTime::now_utc())? {
        return Ok(());
    }
    let leaf = identity(&state)?;
    let tls = match https {
        Some(tx) if state.config.https_cert.is_none() => {
            Some((tx, https_acceptor(&state.config, leaf.clone_identity())?))
        }
        _ => None,
    };
    let quic = quic_config(&state.config, leaf);
    // Build both configs before committing. A failed save leaves both listeners
    // untouched. With rebind=false Quinn only swaps the handshake config.
    drive.store.save(&state)?;
    wt.reload_config(quic, false)?;
    if let Some((tx, acceptor)) = tls {
        tx.send_replace(acceptor);
    }
    pairing_notice();
    Ok(())
}

pub async fn serve(
    mut state: State,
    store: Store,
    update: std::fs::File,
    backend: Backend,
    check_interval: Duration,
) -> Result<()> {
    let leaf = identity(&state)?;
    let c = &mut state.config;
    let listener = TcpListener::bind(c.http_bind).await.context("HTTP bind")?;
    let wt =
        Arc::new(Endpoint::server(quic_config(c, leaf.clone_identity())).context("QUIC bind")?);
    c.http_bind = listener.local_addr()?;
    c.wt_bind = wt.local_addr()?;
    let (https, reload) = if let Some(addr) = c.https_bind {
        let (tx, rx) = watch::channel(https_acceptor(c, leaf)?);
        let listener = TcpListener::bind(addr).await.context("HTTPS bind")?;
        c.https_bind = Some(listener.local_addr()?);
        (Some((listener, rx)), Some(tx))
    } else {
        (None, None)
    };

    state.supports_live_revocation = true;
    store.save(&state)?;
    drop(update);
    if state.needs_pairing {
        pairing_notice();
    }
    let bundle = state.bundle()?;
    let drive = Arc::new(Drive {
        store,
        device_id: state.device_id,
        backend,
        slots: Semaphore::new(state.config.max_concurrency),
        config: state.config,
    });
    println!(
        "Listening on {} and {}{}",
        bundle.http_loopback_url,
        bundle.webtransport_url,
        bundle
            .https_url
            .as_ref()
            .map(|s| format!(" and {s}"))
            .unwrap_or_default()
    );
    let maintenance = async {
        loop {
            tokio::time::sleep(check_interval).await;
            let (drive, wt, reload) = (drive.clone(), wt.clone(), reload.clone());
            if let Err(error) =
                tokio::task::spawn_blocking(move || maintain(&drive, &wt, reload.as_ref())).await?
            {
                eprintln!("Certificate maintenance failed, will retry: {error:#}");
            }
        }
    };
    let http = rest(listener, None, drive.clone());
    let tls = async {
        match https {
            Some((listener, acceptor)) => rest(listener, Some(acceptor), drive.clone()).await,
            None => std::future::pending().await,
        }
    };
    let quic = async {
        let streams = Arc::new(Semaphore::new(128));
        let sessions = Arc::new(Semaphore::new(64));
        loop {
            let permit = sessions.clone().acquire_owned().await?;
            let incoming = wt.accept().await;
            let drive = drive.clone();
            let streams = streams.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = session(incoming, drive, streams).await;
            });
        }
    };
    tokio::select! {
        result = maintenance => result,
        result = http => result,
        result = tls => result,
        result = quic => result,
        result = tokio::signal::ctrl_c() => Ok(result?),
    }
}
