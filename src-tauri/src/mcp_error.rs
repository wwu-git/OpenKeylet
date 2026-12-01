use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::error::Error as StdError;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpErrorStage {
    InputValidation,
    ProjectResolution,
    AuthPrepare,
    PreflightDrift,
    DnsResolution,
    TcpConnect,
    TlsHandshake,
    Proxy,
    Timeout,
    RemoteHttp,
    SshJumpConnect,
    SshJumpTrust,
    SshJumpAuth,
    SshConnect,
    SshHostTrust,
    SshAuth,
    SshExec,
    DuplicateRequestId,
}

impl McpErrorStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InputValidation => "input_validation",
            Self::ProjectResolution => "project_resolution",
            Self::AuthPrepare => "auth_prepare",
            Self::PreflightDrift => "preflight_drift",
            Self::DnsResolution => "dns_resolution",
            Self::TcpConnect => "tcp_connect",
            Self::TlsHandshake => "tls_handshake",
            Self::Proxy => "proxy",
            Self::Timeout => "timeout",
            Self::RemoteHttp => "remote_http",
            Self::SshJumpConnect => "ssh_jump_connect",
            Self::SshJumpTrust => "ssh_jump_trust",
            Self::SshJumpAuth => "ssh_jump_auth",
            Self::SshConnect => "ssh_connect",
            Self::SshHostTrust => "ssh_host_trust",
            Self::SshAuth => "ssh_auth",
            Self::SshExec => "ssh_exec",
            Self::DuplicateRequestId => "duplicate_request_id",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DispatchState {
    No,
    Unknown,
    Yes,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpToolError {
    pub stage: McpErrorStage,
    pub dispatched: DispatchState,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_path: Option<String>,
    pub retryable: bool,
    pub next_action: String,
}

impl McpToolError {
    pub fn new(
        stage: McpErrorStage,
        dispatched: DispatchState,
        code: impl Into<String>,
        message: impl Into<String>,
        next_action: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            dispatched,
            code: code.into(),
            message: message.into(),
            field_path: None,
            retryable: false,
            next_action: next_action.into(),
        }
    }

    pub fn with_field(mut self, field_path: impl Into<String>) -> Self {
        self.field_path = Some(field_path.into());
        self
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn redacted(mut self, redact: impl Fn(String) -> String) -> Self {
        self.message = redact(self.message);
        self.next_action = redact(self.next_action);
        self
    }
}

impl fmt::Display for McpToolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl StdError for McpToolError {}

/// Classify a `reqwest::Error` conservatively.
///
/// Only errors proven to occur before any HTTP request bytes were transmitted
/// receive `DispatchState::No`; all ambiguous timeouts and transfer failures
/// receive `DispatchState::Unknown` so callers do not blindly retry mutations.
pub fn classify_reqwest_error(error: &reqwest::Error) -> McpToolError {
    let mut is_dns = false;
    let mut is_tls = false;
    let mut is_proxy = false;
    let mut is_tcp_refused_or_unreachable = false;

    let mut current: Option<&(dyn StdError + 'static)> = error.source();
    while let Some(source) = current {
        if source.downcast_ref::<webpki::Error>().is_some() {
            is_tls = true;
            break;
        }
        if let Some(io_err) = source.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind;
            match io_err.kind() {
                ErrorKind::ConnectionRefused
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
                | ErrorKind::AddrNotAvailable => {
                    is_tcp_refused_or_unreachable = true;
                }
                _ => {
                    if let Some(inner) = io_err.get_ref() {
                        if inner.downcast_ref::<webpki::Error>().is_some() {
                            is_tls = true;
                            break;
                        }
                        let inner_desc = inner.to_string().to_ascii_lowercase();
                        if inner_desc.contains("certificate")
                            || inner_desc.contains("tls")
                            || inner_desc.contains("handshake")
                            || inner_desc.contains("unknown issuer")
                        {
                            is_tls = true;
                            break;
                        }
                    }
                    let text = io_err.to_string().to_ascii_lowercase();
                    if text.contains("failed to lookup address")
                        || text.contains("no such host")
                        || text.contains("dns error")
                        || text.contains("name or service not known")
                        || text.contains("nodename nor servname")
                    {
                        is_dns = true;
                    }
                }
            }
        }
        let desc = source.to_string().to_ascii_lowercase();
        if error.is_connect()
            && (desc.contains("invalid peer certificate")
                || desc.contains("tls handshake")
                || desc.contains("certificate verify failed")
                || desc.contains("unknown issuer"))
        {
            is_tls = true;
            break;
        }
        if desc.contains("proxy") && error.is_connect() {
            is_proxy = true;
        }
        if !is_dns
            && error.is_connect()
            && (desc.contains("dns error")
                || desc.contains("failed to lookup address")
                || desc.contains("no such host"))
        {
            is_dns = true;
        }
        current = source.source();
    }

    if is_tls {
        return McpToolError::new(
            McpErrorStage::TlsHandshake,
            DispatchState::No,
            "tlsHandshakeFailed",
            "TLS handshake or certificate verification failed before sending the HTTP request",
            "Verify the server TLS certificate, hostname, and system trust store before retrying.",
        );
    }
    if is_proxy && error.is_connect() {
        return McpToolError::new(
            McpErrorStage::Proxy,
            DispatchState::No,
            "proxyConnectFailed",
            "Unable to connect through the configured HTTP proxy before sending the request",
            "Check the proxy configuration and connectivity before retrying.",
        )
        .with_retryable(true);
    }
    if is_dns && error.is_connect() {
        return McpToolError::new(
            McpErrorStage::DnsResolution,
            DispatchState::No,
            "dnsResolutionFailed",
            "DNS resolution failed for the API host before sending the request",
            "Verify the target hostname and DNS/VPN settings before retrying.",
        )
        .with_field("url")
        .with_retryable(true);
    }
    if error.is_timeout() {
        if error.is_connect() {
            return McpToolError::new(
                McpErrorStage::Timeout,
                DispatchState::No,
                "connectTimeout",
                "Timed out while establishing the connection before sending the HTTP request",
                "Check network reachability, firewall, and port, then retry.",
            )
            .with_retryable(true);
        }
        return McpToolError::new(
            McpErrorStage::Timeout,
            DispatchState::Unknown,
            "requestTimeout",
            "API request timed out; the request may already have been received by the server",
            "Check the remote service state before retrying non-idempotent requests.",
        );
    }
    if error.is_connect() || is_tcp_refused_or_unreachable {
        return McpToolError::new(
            McpErrorStage::TcpConnect,
            DispatchState::No,
            "tcpConnectFailed",
            "Unable to connect to API service; check the address, network, VPN/proxy, and port",
            "Verify the target address, port, and network connectivity before retrying.",
        )
        .with_retryable(true);
    }
    if error.is_body() || error.is_decode() {
        return McpToolError::new(
            McpErrorStage::RemoteHttp,
            DispatchState::Unknown,
            "httpTransferFailed",
            "API request or response body transfer failed; the server may have received the request",
            "Check the remote service state before retrying non-idempotent requests.",
        );
    }
    if error.is_builder() {
        return McpToolError::new(
            McpErrorStage::InputValidation,
            DispatchState::No,
            "invalidHttpRequest",
            "Unable to build the API request",
            "Check the request URL, method, headers, and body parameters.",
        );
    }
    McpToolError::new(
        McpErrorStage::RemoteHttp,
        DispatchState::Unknown,
        "httpRequestFailed",
        "API request failed; whether the server received the request is unknown",
        "Check the remote service state before retrying non-idempotent requests.",
    )
}

pub fn downcast_mcp_error(error: &anyhow::Error) -> Option<McpToolError> {
    error.downcast_ref::<McpToolError>().cloned()
}

pub fn ssh_error_from_anyhow(error: &anyhow::Error, message: String) -> McpToolError {
    if let Some(mut structured) = downcast_mcp_error(error) {
        structured.message = message;
        return structured;
    }
    let lower = message.to_ascii_lowercase();
    if lower.contains("disabled") {
        return McpToolError::new(
            McpErrorStage::ProjectResolution,
            DispatchState::No,
            "projectDisabled",
            message,
            "Enable the project in OpenKeylet or select another project.",
        );
    }
    if lower.contains("exceeded the timeout") {
        return McpToolError::new(
            McpErrorStage::Timeout,
            DispatchState::Unknown,
            "sshCommandTimeout",
            message,
            "The command may still be running on the remote host; check remote status before retrying.",
        );
    }
    McpToolError::new(
        McpErrorStage::SshExec,
        DispatchState::Unknown,
        "sshExecutionFailed",
        message,
        "Verify whether the command ran on the remote host before retrying.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_connection_refused_is_classified_as_not_dispatched() {
        // Bind and immediately drop a loopback listener to obtain an unused port.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let client = reqwest::Client::new();
        let err = client
            .get(format!("http://{addr}/health"))
            .send()
            .await
            .unwrap_err();
        let classified = classify_reqwest_error(&err);
        assert_eq!(classified.stage, McpErrorStage::TcpConnect);
        assert_eq!(classified.dispatched, DispatchState::No);
        assert!(classified.retryable);
    }

    #[tokio::test]
    async fn response_timeout_is_conservatively_marked_unknown() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        });

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(80))
            .build()
            .unwrap();
        let err = client
            .get(format!("http://{addr}/slow"))
            .send()
            .await
            .unwrap_err();
        let classified = classify_reqwest_error(&err);
        assert_eq!(classified.stage, McpErrorStage::Timeout);
        assert_eq!(classified.dispatched, DispatchState::Unknown);
        assert!(!classified.retryable);
        server.abort();
    }
}
