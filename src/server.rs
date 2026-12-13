use std::{convert::Infallible, sync::Arc, time::Duration};

use anyhow::{Context, Result};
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
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::Semaphore,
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
    endpoint::IncomingSession,
    tls::{Certificate, CertificateChain, PrivateKey},
};

use crate::{
    Drive, Error, WT_PATH,
    backend::Backend,
    state::{State, Store},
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
    drive.authenticate(auth)?;
    let bytes = read_body(body).await?;
    match (parts.method, parts.uri.path()) {
        (Method::GET, "/v1/status") => Ok(drive.status().await),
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
            || !origin.to_str().is_ok_and(|s| drive.bundle.allows(s)))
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

async fn rest(listener: TcpListener, tls: Option<TlsAcceptor>, drive: Arc<Drive>) -> Result<()> {
    let slots = Arc::new(Semaphore::new(128));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let (stream, _) = listener.accept().await?;
        let drive = drive.clone();
        let tls = tls.clone();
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
    drive.authenticate(message["token"].as_str())?;
    match message["op"].as_str() {
        Some("status") => Ok(drive.status().await),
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
    let value = result.unwrap_or_else(|error| error.reply().1);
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
        .is_some_and(|origin| !drive.bundle.allows(origin))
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

pub async fn serve(mut state: State, store: Store, backend: Backend) -> Result<()> {
    let (der, key) = state.identity()?;
    let identity = Identity::new(
        CertificateChain::single(Certificate::from_der(der)?),
        PrivateKey::from_der_pkcs8(key),
    );
    let c = &mut state.config;
    let listener = TcpListener::bind(c.http_bind).await.context("HTTP bind")?;
    let wt = Endpoint::server(
        ServerConfig::builder()
            .with_bind_address(c.wt_bind)
            .with_identity(identity.clone_identity())
            .keep_alive_interval(Some(Duration::from_secs(8)))
            .build(),
    )
    .context("QUIC bind")?;
    c.http_bind = listener.local_addr()?;
    c.wt_bind = wt.local_addr()?;
    let https = if let Some(addr) = c.https_bind {
        let mut tls = wtransport::tls::server::build_default_tls_config(identity);
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        if let (Some(cert), Some(key)) = (&c.https_cert, &c.https_key) {
            let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
            let key = PrivateKeyDer::from_pem_file(key)?;
            let signed = CertifiedKey::from_der(chain, key, tls.crypto_provider())?;
            tls.cert_resolver = Arc::new(SingleCertAndKey::from(signed));
        }
        let listener = TcpListener::bind(addr).await.context("HTTPS bind")?;
        c.https_bind = Some(listener.local_addr()?);
        Some((listener, TlsAcceptor::from(Arc::new(tls))))
    } else {
        None
    };

    store.save(&state)?;
    let drive = Arc::new(Drive {
        bundle: state.bundle()?,
        backend,
        slots: Semaphore::new(state.config.max_concurrency),
    });
    println!(
        "Listening on {} and {}{}",
        drive.bundle.http_loopback_url,
        drive.bundle.webtransport_url,
        drive
            .bundle
            .https_url
            .as_ref()
            .map(|s| format!(" and {s}"))
            .unwrap_or_default()
    );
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
        result = http => result,
        result = tls => result,
        result = quic => result,
        result = tokio::signal::ctrl_c() => Ok(result?),
    }
}
