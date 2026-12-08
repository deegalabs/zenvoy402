//! Throwaway spike for issue #210: which TLS key-exchange group does a rustls client negotiate
//! with each provider, against a real lightwalletd and against a server set up like the demo
//! merchant (rustls + ring)? Prints one JSON line per handshake. Not production code.
//!
//! Usage:
//!   pq-tls-handshake-spike remote <host> <port> [h2]     # client handshake against a public server
//!   pq-tls-handshake-spike local                         # client x server provider matrix on 127.0.0.1

use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Context, Result};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn providers() -> Vec<(&'static str, CryptoProvider)> {
    #[allow(unused_mut)]
    let mut v = Vec::new();
    #[cfg(feature = "ring")]
    v.push(("ring", rustls::crypto::ring::default_provider()));
    #[cfg(feature = "aws")]
    v.push(("aws-lc-rs", rustls::crypto::aws_lc_rs::default_provider()));
    v
}

fn offered(p: &CryptoProvider) -> String {
    p.kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect::<Vec<_>>()
        .join(",")
}

fn report(
    target: &str,
    client: &str,
    server: &str,
    p: &CryptoProvider,
    conn: &rustls::CommonState,
    ms: u128,
) {
    let group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "none".into());
    let suite = conn
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_else(|| "none".into());
    let version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "none".into());
    let alpn = conn
        .alpn_protocol()
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .unwrap_or_else(|| "none".into());
    println!(
        "{{\"target\":\"{target}\",\"client_provider\":\"{client}\",\"server_provider\":\"{server}\",\
         \"client_offers\":\"{}\",\"version\":\"{version}\",\"suite\":\"{suite}\",\"group\":\"{group}\",\
         \"alpn\":\"{alpn}\",\"handshake_ms\":{ms}}}",
        offered(p)
    );
}

async fn remote(host: &str, port: u16, h2: bool) -> Result<()> {
    for (name, p) in providers() {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(p.clone()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        if h2 {
            cfg.alpn_protocols = vec![b"h2".to_vec()];
        }
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let start = Instant::now();
        let tcp = TcpStream::connect((host, port))
            .await
            .with_context(|| format!("tcp connect {host}:{port}"))?;
        let sni = ServerName::try_from(host.to_string())?;
        match connector.connect(sni, tcp).await {
            Ok(tls) => {
                let ms = start.elapsed().as_millis();
                let (_, conn) = tls.get_ref();
                report(&format!("{host}:{port}"), name, "remote", &p, conn, ms);
            }
            Err(e) => println!(
                "{{\"target\":\"{host}:{port}\",\"client_provider\":\"{name}\",\"error\":\"{e}\"}}"
            ),
        }
    }
    Ok(())
}

async fn local() -> Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_der: CertificateDer<'static> = cert.cert.der().clone();
    let key_der = cert.signing_key.serialize_der();
    for (sname, sp) in providers() {
        for (cname, cp) in providers() {
            let scfg = rustls::ServerConfig::builder_with_provider(Arc::new(sp.clone()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert_der.clone()],
                    PrivateKeyDer::Pkcs8(key_der.clone().into()),
                )?;
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await?;
                let mut tls = acceptor.accept(tcp).await?;
                let mut b = [0u8; 1];
                tls.read_exact(&mut b).await?;
                tls.write_all(&b).await?;
                Ok::<_, anyhow::Error>(())
            });
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert_der.clone())?;
            let ccfg = rustls::ClientConfig::builder_with_provider(Arc::new(cp.clone()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(ccfg));
            let start = Instant::now();
            let tcp = TcpStream::connect(addr).await?;
            let mut tls = connector
                .connect(ServerName::try_from("localhost")?, tcp)
                .await?;
            let ms = start.elapsed().as_millis();
            tls.write_all(b"x").await?;
            let mut b = [0u8; 1];
            tls.read_exact(&mut b).await?;
            let (_, conn) = tls.get_ref();
            report("127.0.0.1 (rustls server)", cname, sname, &cp, conn, ms);
            server.await.map_err(|e| anyhow!("{e}"))??;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("remote") => {
            let host = args.get(2).context("host")?;
            let port: u16 = args.get(3).context("port")?.parse()?;
            remote(host, port, args.get(4).map(String::as_str) == Some("h2")).await
        }
        Some("local") => local().await,
        _ => Err(anyhow!("usage: remote <host> <port> [h2] | local")),
    }
}
