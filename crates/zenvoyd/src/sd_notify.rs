//! Minimal sd_notify(3): tell systemd the daemon has unlocked and passed its local start steps
//! (ADR-0027, issue #89).
//!
//! The unit is `Type=notify`, so it stays `activating` until this message arrives, and
//! `unlock-service` can tell an unlocked daemon from one that died during the unlock. Without
//! `NOTIFY_SOCKET` (any start outside systemd) this does nothing. The message carries no secret.
//! A failed send is logged and the daemon continues: systemd then ends the start at
//! `TimeoutStartSec=` and stops the unit, which fails closed.

use tracing::warn;

/// Sent once, after the keystore unlocked, the guard opened and the wallet was reconciled.
const READY: &[u8] = b"READY=1\nSTATUS=unlocked\n";

/// Sends `READY=1` to `$NOTIFY_SOCKET` when it is set.
pub fn ready() {
    if let Some(addr) = std::env::var_os("NOTIFY_SOCKET") {
        if let Err(e) = send(&addr, READY) {
            warn!(error = %e, "could not notify systemd that the daemon is ready");
        }
    }
}

#[cfg(target_os = "linux")]
fn send(addr: &std::ffi::OsStr, msg: &[u8]) -> std::io::Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::{
        ffi::OsStrExt,
        net::{SocketAddr, UnixDatagram},
    };
    let sock = UnixDatagram::unbound()?;
    let to = match addr.as_bytes().split_first() {
        Some((b'@', name)) => SocketAddr::from_abstract_name(name)?,
        Some((b'/', _)) => SocketAddr::from_pathname(addr)?,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "NOTIFY_SOCKET is neither a path nor an abstract socket name",
            ))
        }
    };
    let sent = sock.send_to_addr(msg, &to)?;
    if sent != msg.len() {
        return Err(std::io::Error::other("short write to NOTIFY_SOCKET"));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn send(_: &std::ffi::OsStr, _: &[u8]) -> std::io::Result<()> {
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn ready_reaches_a_path_socket() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("notify");
        let rx = UnixDatagram::bind(&path).unwrap();
        send(path.as_os_str(), READY).unwrap();
        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1\nSTATUS=unlocked\n");
    }

    #[test]
    fn ready_reaches_an_abstract_socket() {
        use std::os::linux::net::SocketAddrExt;
        let name = format!("zenvoy-notify-test-{}", std::process::id());
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let rx = UnixDatagram::bind_addr(&addr).unwrap();
        send(format!("@{name}").as_ref(), READY).unwrap();
        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], READY);
    }

    #[test]
    fn a_relative_or_foreign_address_is_refused() {
        assert!(send("relative/notify".as_ref(), READY).is_err());
        assert!(send("vsock:2:1234".as_ref(), READY).is_err());
        assert!(send("".as_ref(), READY).is_err());
    }
}
