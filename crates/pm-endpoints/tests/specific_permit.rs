//! Security regression: only specific allow rules may override a "block
//! Internet access" setting for an app (the per-binary permit exception).

use std::net::IpAddr;
use std::sync::Arc;

use pm_database::Databases;
use pm_endpoints::{is_specific_endpoint, parse_endpoint, parse_endpoints};
use pm_geoip::{Coordinates, Location};
use pm_intel::{cache_interface, Entity, FilterLists, StaticLocations};

struct Env {
    _databases: Arc<Databases>,
    lists: Arc<FilterLists>,
    locations: Arc<StaticLocations>,
}

fn env() -> Env {
    let databases = Arc::new(Databases::without_disk());
    databases.register_injected("cache", "Cache database").unwrap();
    databases
        .inject("cache", Box::new(pm_database::MemoryStorage::new()))
        .unwrap();
    let lists = Arc::new(FilterLists::with_capacity(cache_interface(&databases), 100, 10, 5, 20, 20));
    lists.set_loaded(true);
    let mut locations = StaticLocations::new();
    locations.insert(
        "194.232.104.1".parse().unwrap(),
        Location {
            country: pm_geoip::get_country_info("AT"),
            coordinates: Coordinates::default(),
            asn: 1901,
            as_org: "Example AT".to_string(),
            ..Location::default()
        },
    );
    Env { _databases: databases, lists, locations: Arc::new(locations) }
}

fn entity(env: &Env, domain: &str, ip: &str) -> Entity {
    let mut e = Entity::new(Arc::clone(&env.lists), env.locations.clone());
    e.domain = domain.to_string();
    e.ip = Some(ip.parse::<IpAddr>().unwrap());
    e.protocol = 6;
    e.port = 443;
    e.init(0);
    e
}

#[test]
fn specific_rules_qualify() {
    for rule in ["+ example.com", "+ .example.com", "+ 194.232.104.1", "+ 194.232.104.0/24", "+ 2001:db8::/48"] {
        let ep = parse_endpoint(rule).unwrap();
        assert!(is_specific_endpoint(&ep.kind), "{rule} should be specific");
    }
}

#[test]
fn broad_rules_do_not_qualify() {
    for rule in [
        "+ *",
        "+ Internet",
        "+ AT",
        "+ C:EU",
        "+ AS1901",
        "+ L:TRAC",
        "+ *example*",
        "+ *.com",
        "+ example*",
        "+ 0.0.0.0/0",
        "+ 194.0.0.0/8",
        "+ ::/0",
        "+ 2001::/16",
    ] {
        let ep = parse_endpoint(rule).unwrap();
        assert!(!is_specific_endpoint(&ep.kind), "{rule} must not be specific");
    }
}

#[test]
fn country_permit_does_not_override_internet_block() {
    let env = env();
    // An app with "+ AT" must not escape "block Internet access" for every
    // Austrian server; a named domain still may.
    let (country_rules, err) = parse_endpoints(&["+ AT"]);
    assert!(err.is_none());
    assert!(!country_rules.match_specific_permit(&mut entity(&env, "example.at.", "194.232.104.1")));

    let (domain_rules, err) = parse_endpoints(&["+ example.at"]);
    assert!(err.is_none());
    assert!(domain_rules.match_specific_permit(&mut entity(&env, "example.at.", "194.232.104.1")));
}
