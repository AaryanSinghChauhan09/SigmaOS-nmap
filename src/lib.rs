// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! SigmaOS-nmap — Network scanning and discovery tool inspired by nmap.
//!
//! Provides port scanning, host discovery, and service detection
//! capabilities for network reconnaissance and security auditing.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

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
        let mut ports = Vec::new();

        for port in &self.config.ports {
            let result = self.scan_port(ip, *port).await;
            if let Ok(state) = result {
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

        Ok(HostResult {
            ip,
            is_up: !ports.is_empty(),
            hostname: None,
            ports,
            latency_ms: Some(latency),
        })
    }

    async fn scan_port(&self, ip: IpAddr, port: u16) -> Result<PortState, String> {
        match self.config.scan_type {
            ScanType::TcpConnect => self.tcp_connect_scan(ip, port).await,
            ScanType::Ping => self.ping_scan(ip).await,
            _ => Ok(PortState::Filtered),
        }
    }

    async fn tcp_connect_scan(&self, ip: IpAddr, port: u16) -> Result<PortState, String> {
        let addr = SocketAddr::new(ip, port);
        match tokio::net::TcpStream::connect(&addr).await {
            Ok(_) => Ok(PortState::Open),
            Err(_) => Ok(PortState::Closed),
        }
    }

    async fn ping_scan(&self, ip: IpAddr) -> Result<PortState, String> {
        // Simplified ping: try connecting to port 80 as a basic reachability check
        self.tcp_connect_scan(ip, 80).await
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

    pub async fn scan_range(&self, start: Ipv4Addr, end: Ipv4Addr) -> Vec<HostResult> {
        let mut results = Vec::new();
        let mut ip = u32::from(start);

        while ip <= u32::from(end) {
            let addr = Ipv4Addr::from(ip);
            if let Ok(result) = self.scan_host(IpAddr::V4(addr)).await {
                results.push(result);
            }
            ip += 1;
        }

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

    #[test]
    fn test_status_line() {
        let nmap = SigmaOSNmap::with_default_config();
        let line = nmap.status_line();
        assert!(line.contains("nmap"));
    }
}
