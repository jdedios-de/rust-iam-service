use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{Arc, mpsc},
    thread::JoinHandle,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use tokio::task;

use crate::application::ports::email_delivery::{EmailDelivery, EmailDeliveryError, EmailMessage};

struct SocketDeadline {
    cancel: mpsc::Sender<()>,
    watchdog: Option<JoinHandle<()>>,
}

impl SocketDeadline {
    fn start(socket: &TcpStream, deadline: Duration) -> std::io::Result<Self> {
        let watchdog_socket = socket.try_clone()?;
        let (cancel, cancelled) = mpsc::channel();
        let watchdog = std::thread::spawn(move || {
            if cancelled.recv_timeout(deadline).is_err() {
                let _ = watchdog_socket.shutdown(Shutdown::Both);
            }
        });
        Ok(Self {
            cancel,
            watchdog: Some(watchdog),
        })
    }
}

impl Drop for SocketDeadline {
    fn drop(&mut self) {
        let _ = self.cancel.send(());
        if let Some(watchdog) = self.watchdog.take() {
            let _ = watchdog.join();
        }
    }
}

#[derive(Clone)]
pub struct BrevoSmtpEmailDelivery {
    host: String,
    port: u16,
    username: String,
    password: String,
    sender: String,
    tls_config: Arc<ClientConfig>,
}

impl BrevoSmtpEmailDelivery {
    // rustls currently deprecates its ring provider because it lacks post-quantum
    // algorithms; this service explicitly enables ring and uses it intentionally.
    #[allow(deprecated)]
    pub fn new(
        host: String,
        port: u16,
        username: String,
        password: String,
        sender: String,
    ) -> Result<Self, std::io::Error> {
        if !validate_header(&sender) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid sender address",
            ));
        }
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| std::io::Error::other("invalid TLS protocol configuration"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Self {
            host,
            port,
            username,
            password,
            sender,
            tls_config: Arc::new(tls_config),
        })
    }

    fn send_blocking(
        &self,
        message: EmailMessage,
        socket_address: SocketAddr,
    ) -> Result<(), EmailDeliveryError> {
        if !validate_header(&message.recipient) {
            return Err(EmailDeliveryError::Permanent);
        }
        if !validate_header(&message.subject) {
            return Err(EmailDeliveryError::Permanent);
        }
        if !message.recipient.contains('@') || !self.sender.contains('@') {
            return Err(EmailDeliveryError::Permanent);
        }

        let socket = TcpStream::connect_timeout(&socket_address, Duration::from_secs(5))
            .map_err(|_| EmailDeliveryError::Transient)?;
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|_| EmailDeliveryError::Transient)?;
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .map_err(|_| EmailDeliveryError::Transient)?;
        // A cloned descriptor lets the watchdog interrupt even a peer that
        // trickles bytes often enough to evade individual socket timeouts.
        let _deadline = SocketDeadline::start(&socket, Duration::from_secs(60))
            .map_err(|_| EmailDeliveryError::Transient)?;
        let server_name = rustls::pki_types::ServerName::try_from(self.host.clone())
            .map_err(|_| EmailDeliveryError::Permanent)?;
        let connection = ClientConnection::new(self.tls_config.clone(), server_name)
            .map_err(|_| EmailDeliveryError::Transient)?;
        let mut stream = StreamOwned::new(connection, socket);

        expect_response(&mut stream, &[220])?;
        command(&mut stream, "EHLO rust-iam-service\r\n", &[250])?;
        command(&mut stream, "AUTH LOGIN\r\n", &[334])?;
        command(
            &mut stream,
            &format!("{}\r\n", STANDARD.encode(&self.username)),
            &[334],
        )?;
        command(
            &mut stream,
            &format!("{}\r\n", STANDARD.encode(&self.password)),
            &[235],
        )?;
        command(
            &mut stream,
            &format!("MAIL FROM:<{}>\r\n", self.sender),
            &[250],
        )?;
        command(
            &mut stream,
            &format!("RCPT TO:<{}>\r\n", message.recipient),
            &[250, 251],
        )?;
        command(&mut stream, "DATA\r\n", &[354])?;

        let body = message.text_body.replace("\r\n", "\n").replace('\r', "\n");
        let escaped_body = body
            .lines()
            .map(|line| {
                if line.starts_with('.') {
                    format!(".{line}")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n");
        let payload = format!(
            "From: <{}>\r\nTo: <{}>\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{}\r\n.\r\n",
            self.sender, message.recipient, message.subject, escaped_body
        );
        stream
            .write_all(payload.as_bytes())
            .map_err(|_| EmailDeliveryError::Transient)?;
        stream.flush().map_err(|_| EmailDeliveryError::Transient)?;
        expect_response(&mut stream, &[250])?;
        let _ = command(&mut stream, "QUIT\r\n", &[221]);
        Ok(())
    }
}

#[async_trait::async_trait]
impl EmailDelivery for BrevoSmtpEmailDelivery {
    async fn send(&self, message: EmailMessage) -> Result<(), EmailDeliveryError> {
        let addresses = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((self.host.as_str(), self.port)),
        )
        .await
        .map_err(|_| EmailDeliveryError::Transient)?
        .map_err(|_| EmailDeliveryError::Transient)?;
        let socket_address = addresses
            .into_iter()
            .next()
            .ok_or(EmailDeliveryError::Transient)?;
        let adapter = self.clone();
        task::spawn_blocking(move || adapter.send_blocking(message, socket_address))
            .await
            .map_err(|_| EmailDeliveryError::Transient)?
    }
}

fn validate_header(value: &str) -> bool {
    !value.is_empty() && !value.contains('\r') && !value.contains('\n')
}

fn command<S: Read + Write>(
    stream: &mut S,
    value: &str,
    accepted: &[u16],
) -> Result<(), EmailDeliveryError> {
    stream
        .write_all(value.as_bytes())
        .map_err(|_| EmailDeliveryError::Transient)?;
    stream.flush().map_err(|_| EmailDeliveryError::Transient)?;
    expect_response(stream, accepted)
}

fn expect_response<S: Read>(stream: &mut S, accepted: &[u16]) -> Result<(), EmailDeliveryError> {
    let mut response = Vec::new();
    let mut line = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        stream
            .read_exact(&mut byte)
            .map_err(|_| EmailDeliveryError::Transient)?;
        line.push(byte[0]);
        if byte[0] == b'\n' {
            response.extend_from_slice(&line);
            let code = line
                .get(0..3)
                .and_then(|digits| std::str::from_utf8(digits).ok())
                .and_then(|digits| digits.parse::<u16>().ok())
                .ok_or(EmailDeliveryError::Transient)?;
            let continuation = line.get(3) == Some(&b'-');
            line.clear();
            if !continuation {
                if accepted.contains(&code) {
                    return Ok(());
                }
                return if (400..600).contains(&code) && code < 500 {
                    Err(EmailDeliveryError::Transient)
                } else {
                    Err(EmailDeliveryError::Permanent)
                };
            }
        }
        if response.len() + line.len() > 16 * 1024 {
            return Err(EmailDeliveryError::Transient);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_header_injection() {
        assert!(validate_header("valid@example.test"));
        assert!(!validate_header("subject\r\nBcc: attacker@example.test"));
    }

    #[test]
    fn classifies_smtp_temporary_and_permanent_responses() {
        let mut temporary = std::io::Cursor::new(b"421 temporary failure\r\n".to_vec());
        assert!(matches!(
            expect_response(&mut temporary, &[250]),
            Err(EmailDeliveryError::Transient)
        ));
        let mut permanent = std::io::Cursor::new(b"550 mailbox rejected\r\n".to_vec());
        assert!(matches!(
            expect_response(&mut permanent, &[250]),
            Err(EmailDeliveryError::Permanent)
        ));
    }
}
