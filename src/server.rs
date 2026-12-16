use std::{convert::Infallible, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use futures_util::stream::try_unfold;
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Frame, Incoming},
    header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, ORIGIN, VARY},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Semaphore, watch},
    time::{Instant, timeout, timeout_at},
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
    backend::{Backend, Body, BoxError, full},
    state::{Config, State, Store},
};

const READ_TIMEOUT: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(120);
type Reply = Response<Body>;
type Output = (u8, Body);
const MIME: [&str; 4] = [
    "application/octet-stream",
    "text/event-stream",
    "application/x-ndjson",
    "application/json",
];

fn reply(result: Result<Output, Error>) -> Reply {
    let (status, (tag, body)) = match result {
        Ok(output) => (StatusCode::OK, output),
        Err(error) => {
            let (status, body) = error.reply();
            (status, (3, full(body.to_string())))
        }
    };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, MIME[tag as usize])
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(body)
        .unwrap()
}

// HTTP and QUIC share admission. The permit follows the response body, so
// even a slow reader occupies just one slot and cannot queue more upstream work.
async fn invoke(drive: &Drive, token: Option<&str>, code: u8, body: Body) -> Result<Output, Error> {
    let state = drive.authenticate(token).await?;
    if code == 0 {
        return Ok((3, full(drive.status(&state).await?)));
    }
    if !matches!(code, 1 | 2) {
        return Err(Error::NotFound);
    }
    drop(state);
    let permit = drive
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Busy)?;
    let deadline = Instant::now() + CALL_TIMEOUT;
    let (tag, stream) = timeout_at(deadline, drive.backend.open(code == 2, body))
        .await
        .map_err(|_| Error::Timeout)??;
    Ok((tag, guard(stream, permit, deadline)))
}

fn guard(stream: Body, permit: tokio::sync::OwnedSemaphorePermit, deadline: Instant) -> Body {
    let guarded = try_unfold((stream, permit), move |(mut stream, permit)| async move {
        let next = timeout_at(deadline, stream.frame()).await?.transpose()?;
        Ok::<_, std::io::Error>(next.map(|frame| (frame, (stream, permit))))
    });
    StreamBody::new(guarded).boxed_unsync()
}

async fn handle_http(req: Request<Incoming>, drive: &Drive) -> Result<Output, Error> {
    let (parts, body) = req.into_parts();
    if parts.headers.get_all(AUTHORIZATION).iter().count() != 1 {
        return Err(Error::Unauthorized);
    }
    let auth = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));
    if parts.uri.query().is_some() {
        return Err(Error::BadRequest);
    }
    let code = match (parts.method, parts.uri.path()) {
        (Method::GET, "/v2/status") => 0,
        (Method::POST, "/v2/invoke/text") => 1,
        (Method::POST, "/v2/invoke/bytes") => 2,
        _ => return Err(Error::NotFound),
    };
    invoke(
        drive,
        auth,
        code,
        body.map_err(std::io::Error::other).boxed_unsync(),
    )
    .await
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
        Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header("access-control-allow-methods", "GET, POST, OPTIONS")
            .header(
                "access-control-allow-headers",
                "Authorization, Content-Type, Idempotency-Key",
            )
            .header("access-control-allow-private-network", "true")
            .header("access-control-max-age", "600")
            .body(full(""))
            .unwrap()
    } else {
        reply(handle_http(req, &drive).await)
    };
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = origin {
        response
            .headers_mut()
            .insert("access-control-allow-origin", origin);
    }
    Ok(response)
}

// Share Hyper's protocol machinery between plain and TLS sockets. This is
// a borrowed trait object, with no extra per-connection heap allocation.
trait Socket: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Socket for T {}

async fn serve_http(io: &mut dyn Socket, drive: Arc<Drive>) {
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
        let (mut stream, _) = listener.accept().await?;
        let drive = drive.clone();
        let tls = tls.as_ref().map(|rx| rx.borrow().clone());
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(tls) = tls {
                if let Ok(Ok(mut stream)) = timeout(READ_TIMEOUT, tls.accept(stream)).await {
                    serve_http(&mut stream, drive).await;
                }
            } else {
                serve_http(&mut stream, drive).await;
            }
        });
    }
}

// One stream per call. The first byte selects status, text or the pinned
// byte endpoint. Exactly 51 ASCII bytes authenticate this stream. FIN ends
// the opaque payload. No body-length allocation or per-chunk framing.
async fn dispatch(mut recv: RecvStream, drive: &Drive) -> Result<Output, Error> {
    let mut head = [0; 52];
    timeout(READ_TIMEOUT, recv.read_exact(&mut head))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::BadRequest)?;
    let token = std::str::from_utf8(&head[1..]).ok();
    // Consume the status FIN. Dropping recv early sends STOP_SENDING and
    // races a browser waiting for acknowledgement of writer.close().
    if head[0] == 0 {
        if timeout(READ_TIMEOUT, recv.read(&mut [0u8; 1]))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::BadRequest)?
            .is_some()
        {
            return Err(Error::BadRequest);
        }
        return invoke(drive, token, 0, full("")).await;
    }
    let stream = try_unfold(recv, |mut recv| async move {
        let next = recv.quic_stream_mut().read_chunk(64 * 1024, true).await?;
        Ok::<_, std::io::Error>(next.map(|c| (Frame::data(c.bytes), recv)))
    });
    invoke(
        drive,
        token,
        head[0],
        StreamBody::new(stream).boxed_unsync(),
    )
    .await
}

async fn stream(mut send: SendStream, recv: RecvStream, drive: Arc<Drive>) {
    let result = tokio::select! {
        biased;
        _=send.stopped()=>return,
        result=dispatch(recv,&drive)=>result,
    };
    let response = reply(result);
    let status = response.status().as_u16().to_be_bytes();
    let tag = MIME
        .iter()
        .position(|v| response.headers()[CONTENT_TYPE] == *v)
        .unwrap();
    let mut body = response.into_body();
    let transfer = async {
        send.write_all(&[status[0], status[1], tag as u8]).await?;
        loop {
            let next = tokio::select! {
                biased;
                _=send.stopped()=>return Ok(()),
                result=body.frame()=>result,
            };
            let Some(frame) = next else {
                break;
            };
            if let Ok(chunk) = frame?.into_data() {
                send.quic_stream_mut().write_chunk(chunk).await?;
            }
        }
        send.finish().await?;
        Ok::<(), BoxError>(())
    };
    if !matches!(timeout(CALL_TIMEOUT, transfer).await, Ok(Ok(()))) {
        let _ = send.reset(1u32.into());
    }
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
    let (config, device_id) = state.into_server()?;
    let drive = Arc::new(Drive {
        store: Arc::new(store),
        device_id,
        backend,
        slots: Arc::new(Semaphore::new(config.max_concurrency)),
        config,
    });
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
