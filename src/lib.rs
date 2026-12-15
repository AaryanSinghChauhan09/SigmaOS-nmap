// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! SigmaOS-nmap — Network scanning and discovery tool inspired by nmap.
//!
//! Provides port scanning, host discovery, and service detection
//! capabilities for network reconnaissance and security auditing.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanType {
    Ping,
    TcpConnect,
    TcpSyn,
    Udp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    pub port: u16,
    pub state: PortState,
    pub service: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    Unfiltered,
}

impl std::fmt::Display for PortState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open => write!(f, "open"),
            Self::Closed => write!(f, "closed"),
            Self::Filtered => write!(f, "filtered"),
            Self::Unfiltered => write!(f, "unfiltered"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub ip: IpAddr,
    pub is_up: bool,
    pub hostname: Option<String>,
    pub ports: Vec<PortResult>,
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub scan_type: ScanType,
    pub ports: Vec<u16>,
    pub timeout: Duration,
    pub parallelism: usize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            scan_type: ScanType::TcpConnect,
            ports: vec![22, 80, 443, 3306, 5432, 6379, 27017],
            timeout: Duration::from_secs(2),
            parallelism: 100,
        }
    }
}

pub struct SigmaOSNmap {
    config: ScanConfig,
}

impl SigmaOSNmap {
    pub fn new(config: ScanConfig) -> Self {
        Self { config }
    }

    pub fn with_default_config() -> Self {
        Self::new(ScanConfig::default())
    }

    pub async fn scan_host(&self, ip: IpAddr) -> Result<HostResult, String> {
        let start = std::time::Instant::now();

        // Host-discovery scans probe reachability once, not per-port.
        if self.config.scan_type == ScanType::Ping {
            let state = self.ping_scan(ip).await?;
            let latency = start.elapsed().as_millis() as u64;
            return Ok(HostResult {
                ip,
                is_up: state == PortState::Open,
                hostname: None,
                ports: Vec::new(),
                latency_ms: Some(latency),
            });
        }

        let mut ports = Vec::new();
        for port in &self.config.ports {
            if let Ok(state) = self.scan_port(ip, *port).await {
                if state != PortState::Closed {
                    ports.push(PortResult {
                        port: *port,
                        state,
                        service: self.guess_service(*port),
                    });
                }
            }
        }

        let latency = start.elapsed().as_millis() as u64;
        let is_up = ports.iter().any(|p| p.state == PortState::Open);

        Ok(HostResult {
            ip,
            is_up,
            hostname: None,
            ports,
            latency_ms: Some(latency),
        })
    }

    async fn scan_port(&self, ip: IpAddr, port: u16) -> Result<PortState, String> {
        match self.config.scan_type {
            ScanType::TcpConnect => self.tcp_connect_scan(ip, port).await,
            ScanType::Ping => self.ping_scan(ip).await,
            // SYN and UDP scans need raw sockets; fail fast rather than
            // silently reporting every port as filtered.
            other => Err(format!("{other:?} scan requires raw-socket support")),
        }
    }

    async fn tcp_connect_scan(&self, ip: IpAddr, port: u16) -> Result<PortState, String> {
        let addr = SocketAddr::new(ip, port);
        match tokio::time::timeout(self.config.timeout, tokio::net::TcpStream::connect(&addr)).await
        {
            Ok(Ok(_)) => Ok(PortState::Open),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                Ok(PortState::Closed)
            }
            _ => Ok(PortState::Filtered),
        }
    }

    /// Host discovery via ICMP echo using the system `ping` binary.
    /// Falls back to a TCP connect probe on common service ports when the
    /// ping binary is unavailable (e.g. minimal containers).
    async fn ping_scan(&self, ip: IpAddr) -> Result<PortState, String> {
        let timeout_secs = self.config.timeout.as_secs().max(1).to_string();
        match tokio::process::Command::new("ping")
            .args(["-c", "1", "-W", &timeout_secs, &ip.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await
        {
            Ok(status) if status.success() => return Ok(PortState::Open),
            Ok(_) => return Ok(PortState::Filtered),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("ping: {e}")),
        }
        // Fallback: TCP connect to well-known ports.
        for port in [443u16, 80, 22] {
            if self.tcp_connect_scan(ip, port).await? == PortState::Open {
                return Ok(PortState::Open);
            }
        }
        Ok(PortState::Filtered)
    }

    fn guess_service(&self, port: u16) -> Option<String> {
        match port {
            21 => Some("ftp".into()),
            22 => Some("ssh".into()),
            23 => Some("telnet".into()),
            25 => Some("smtp".into()),
            53 => Some("dns".into()),
            80 => Some("http".into()),
            110 => Some("pop3".into()),
            143 => Some("imap".into()),
            443 => Some("https".into()),
            3306 => Some("mysql".into()),
            5432 => Some("postgresql".into()),
            6379 => Some("redis".into()),
            27017 => Some("mongodb".into()),
            _ => None,
        }
    }

    /// Scan an inclusive IPv4 range with bounded parallelism
    /// (`config.parallelism` concurrent hosts). Results are sorted by IP.
    pub async fn scan_range(&self, start: Ipv4Addr, end: Ipv4Addr) -> Vec<HostResult> {
        let config = self.config.clone();
        let semaphore = Arc::new(Semaphore::new(config.parallelism.max(1)));
        let mut set = JoinSet::new();

        let mut ip = u32::from(start);
        while ip <= u32::from(end) {
            let addr = IpAddr::V4(Ipv4Addr::from(ip));
            let config = config.clone();
            let semaphore = semaphore.clone();
            set.spawn(async move {
                let _permit = semaphore.acquire_owned().await.ok()?;
                SigmaOSNmap::new(config).scan_host(addr).await.ok()
            });
            ip += 1;
            if ip == u32::MAX {
                break; // avoid wrap-around on the full IPv4 space
            }
        }

        let mut results = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(host)) = joined {
                results.push(host);
            }
        }
        results.sort_by_key(|h| h.ip);
        results
    }

    pub fn status_line(&self) -> String {
        format!(
            "nmap: scan_type={:?}, ports={}, timeout={:?}",
            self.config.scan_type,
            self.config.ports.len(),
            self.config.timeout
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = ScanConfig::default();
        assert_eq!(config.ports.len(), 7);
        assert_eq!(config.parallelism, 100);
    }

    #[test]
    fn test_service_guessing() {
        let nmap = SigmaOSNmap::with_default_config();
        assert_eq!(nmap.guess_service(22), Some("ssh".into()));
        assert_eq!(nmap.guess_service(80), Some("http".into()));
        assert_eq!(nmap.guess_service(443), Some("https".into()));
        assert_eq!(nmap.guess_service(9999), None);
    }

    #[tokio::test]
    async fn test_localhost_closed_port() {
        // Reserve then release an ephemeral port: connects are refused
        // deterministically regardless of services running on the host.
        let port = {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.local_addr().unwrap().port()
        };
        let nmap = SigmaOSNmap::new(ScanConfig {
            ports: vec![port],
            ..ScanConfig::default()
        });
        let host = nmap
            .scan_host(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap();
        assert!(!host.is_up);
    }

    #[tokio::test]
    async fn test_scan_range_single_host() {
        let nmap = SigmaOSNmap::with_default_config();
        let results = nmap
            .scan_range(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST)
            .await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn test_status_line() {
        let nmap = SigmaOSNmap::with_default_config();
        let line = nmap.status_line();
        assert!(line.contains("nmap"));
    }
}
