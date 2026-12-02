// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-nmap CLI

use sigmaos_nmap::SigmaOSNmap;
use std::env;
use std::net::Ipv4Addr;
use std::process::exit;

fn usage() -> ! {
    eprintln!("sigmaos-nmap — SigmaOS network scanning and discovery tool");
    eprintln!();
    eprintln!("Usage:");
    eprintln!("  sigmaos-nmap scan <ip>");
    eprintln!("  sigmaos-nmap scan-range <start-ip> <end-ip>");
    eprintln!("  sigmaos-nmap status");
    eprintln!();
    eprintln!("Examples:");
    eprintln!("  sigmaos-nmap scan 192.168.1.1");
    eprintln!("  sigmaos-nmap scan-range 192.168.1.1 192.168.1.10");
    exit(2);
}

fn main() {
    env_logger::init();

    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    let rt = tokio::runtime::Runtime::new().unwrap();

    let result: Result<(), String> = rt.block_on(async {
        match cmd {
            "scan" => {
                if rest.is_empty() {
                    return Err("Usage: scan <ip>".into());
                }
                let ip: std::net::IpAddr =
                    rest[0].parse().map_err(|e| format!("Invalid IP: {}", e))?;

                let nmap = SigmaOSNmap::with_default_config();
                let result = nmap.scan_host(ip).await?;

                println!("Host: {}", result.ip);
                println!("Status: {}", if result.is_up { "UP" } else { "DOWN" });
                if let Some(latency) = result.latency_ms {
                    println!("Latency: {}ms", latency);
                }

                if !result.ports.is_empty() {
                    println!("Open ports:");
                    for port in &result.ports {
                        println!("  {} ({})", port.port, port.state);
                        if let Some(service) = &port.service {
                            println!("    Service: {}", service);
                        }
                    }
                }

                Ok(())
            }
            "scan-range" => {
                if rest.len() < 2 {
                    return Err("Usage: scan-range <start-ip> <end-ip>".into());
                }
                let start: Ipv4Addr = rest[0]
                    .parse()
                    .map_err(|e| format!("Invalid start IP: {}", e))?;
                let end: Ipv4Addr = rest[1]
                    .parse()
                    .map_err(|e| format!("Invalid end IP: {}", e))?;

                let nmap = SigmaOSNmap::with_default_config();
                let results = nmap.scan_range(start, end).await;

                println!("Scan results for {} - {}:", start, end);
                for result in results {
                    println!(
                        "  {}: {}",
                        result.ip,
                        if result.is_up { "UP" } else { "DOWN" }
                    );
                    for port in &result.ports {
                        println!("    Port {} ({})", port.port, port.state);
                    }
                }

                Ok(())
            }
            "status" => {
                let nmap = SigmaOSNmap::with_default_config();
                println!("{}", nmap.status_line());
                Ok(())
            }
            _ => usage(),
        }
    });

    if let Err(e) = result {
        eprintln!("sigmaos-nmap: {}", e);
        exit(1);
    }
}
