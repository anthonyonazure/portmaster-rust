//! The resolver takes the operating system's nameservers from `pm-netenv`,
//! like Go's resolver uses `netenv.Nameservers()`.

use pm_resolver::env::nameservers_from_netenv;
use pm_resolver::{Environment, SystemEnvironment};

#[test]
fn netenv_nameservers_are_converted_and_deduplicated() {
    let ns = |ip: &str, search: &[&str]| pm_netenv::Nameserver {
        ip: ip.parse().unwrap(),
        search: search.iter().map(|s| s.to_string()).collect(),
    };
    let converted = nameservers_from_netenv(vec![
        ns("192.168.1.1", &["home.arpa."]),
        ns("192.168.1.1", &[]),
        ns("2001:db8::53", &[]),
    ]);
    assert_eq!(converted.len(), 2);
    assert_eq!(converted[0].ip, "192.168.1.1".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(converted[0].search, vec!["home.arpa.".to_string()]);
    assert_eq!(converted[1].ip, "2001:db8::53".parse::<std::net::IpAddr>().unwrap());
}

/// Regression (Windows VM test, December 2026): on Windows the resolver read
/// only `/etc/resolv.conf`, which does not exist there, so it had no system
/// resolvers and names that only the network's own DNS server knows (local
/// device names, VPN internal names, reverse lookups of local addresses) could
/// not be resolved. Any Windows host with a working network has a DNS server.
#[cfg(windows)]
#[test]
fn windows_dns_servers_reach_the_resolver() {
    let servers = SystemEnvironment.nameservers();
    assert!(!servers.is_empty(), "no system DNS servers found on Windows");
    println!("system DNS servers: {:?}", servers.iter().map(|s| s.ip).collect::<Vec<_>>());
}

/// On every platform the resolver's list matches what `pm-netenv` reports.
#[test]
fn system_environment_uses_netenv() {
    let expected: Vec<_> = nameservers_from_netenv(pm_netenv::nameservers())
        .into_iter()
        .map(|ns| ns.ip)
        .collect();
    let actual: Vec<_> = SystemEnvironment.nameservers().into_iter().map(|ns| ns.ip).collect();
    assert_eq!(actual, expected);
}
