//! The tunnel switch (`spn/enable`) is the user's choice. While it is on, the
//! firewall blocks traffic meant for the tunnel whenever the tunnel is not
//! ready. Regression (Azure Windows VM, December 2026): a restart, a failed
//! reconnect or a stopped core switched it off, so that traffic left with the
//! real address. Only the user (disconnect) or disabling the module may.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use pm_api::{Api, Request};
use pm_config::Config;
use pm_database::{Databases, MemoryStorage};
use pm_geoip::GeoIp;
use pm_xray::{ProcessAdapter, Xray, XRAY_DB};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct FakeChild;
impl pm_xray::ChildHandle for FakeChild {
    fn id(&self) -> u32 {
        4242
    }
    fn try_wait(&mut self) -> Result<Option<i32>, String> {
        Ok(None)
    }
    fn kill(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn wait(&mut self) -> Result<i32, String> {
        Ok(0)
    }
}

/// Starts a fake Xray, or fails like an Xray that exits at once.
struct SwitchableAdapter {
    fail: Arc<AtomicBool>,
}

impl ProcessAdapter for SwitchableAdapter {
    fn spawn(
        &self,
        _binary: &str,
        _config: &std::path::Path,
    ) -> Result<Box<dyn pm_xray::ChildHandle>, String> {
        if self.fail.load(Ordering::SeqCst) {
            Err("xray process exited immediately with status 23".into())
        } else {
            Ok(Box::new(FakeChild))
        }
    }
}

struct Env {
    config: Arc<Config>,
    xray: Arc<Xray>,
    fail: Arc<AtomicBool>,
    node_id: String,
}

impl Env {
    fn switched_on(&self) -> bool {
        self.config.get_as_bool("spn/enable", false)()
    }

    fn set_switch(&self, on: bool) {
        self.config
            .set_config_option("spn/enable", serde_json::Value::Bool(on))
            .expect("set spn/enable");
    }
}

fn env() -> Env {
    let config = Config::new();
    pm_xray::register_options(&config).expect("register options");
    let databases = Arc::new(Databases::without_disk());
    databases.register_injected(XRAY_DB, "test").unwrap();
    databases
        .inject(XRAY_DB, Box::new(MemoryStorage::new()))
        .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "pm-xray-switch-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let fail = Arc::new(AtomicBool::new(false));
    let xray = Xray::with_adapter(
        &config,
        &databases,
        Arc::new(GeoIp::new()),
        dir,
        "/opt/bin/xray-rust".into(),
        Box::new(SwitchableAdapter {
            fail: Arc::clone(&fail),
        }),
    );
    let api = Api::new("127.0.0.1:0");
    api.set_dev_mode(true);
    xray.register_api(&api).unwrap();
    let mut request = Request::new("POST", "/api/v1/xray/nodes/manual");
    request.body = br#"{"url":"ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@203.0.113.7:8443#test-node","name":"test-node"}"#.to_vec();
    request = request.with_header("content-type", "application/json");
    let response = api.handle(request);
    assert_eq!(response.status, 200, "{}", response.body_string());
    let node_id = xray.store.list_nodes().unwrap()[0].id.clone();
    Env {
        config,
        xray,
        fail,
        node_id,
    }
}

/// The tunnel is on and connected, as after the user pressed connect.
fn connected_env() -> Env {
    let env = env();
    env.xray.connect_node(&env.node_id, None).expect("connect");
    assert!(env.xray.is_connected());
    assert!(env.switched_on(), "connecting switches the tunnel on");
    env
}

#[test]
fn a_failed_reconnect_keeps_the_tunnel_switched_on() {
    let env = connected_env();
    env.fail.store(true, Ordering::SeqCst);
    assert!(env.xray.connect_last().is_err());
    assert!(!env.xray.is_connected());
    assert!(
        env.switched_on(),
        "a failed reconnect must not switch the tunnel off, or traffic for it leaves directly"
    );
}

#[test]
fn stopping_the_core_keeps_the_tunnel_switched_on() {
    let env = connected_env();
    env.xray.stop();
    assert!(
        env.switched_on(),
        "a restart must find the tunnel still switched on"
    );
}

#[test]
fn start_reconnects_a_tunnel_that_was_on_without_auto_connect() {
    let env = connected_env();
    env.xray.stop();
    env.set_switch(true);
    assert!(!env.config.get_as_bool(pm_xray::CFG_XRAY_AUTO_CONNECT, true)(), "auto-connect is off");

    env.xray.start();

    assert!(env.switched_on(), "the tunnel stays switched on after start");
    assert!(env.xray.is_connected(), "and it is connected again");
}

#[test]
fn a_failed_start_keeps_the_tunnel_switched_on() {
    let env = connected_env();
    env.xray.stop();
    env.set_switch(true);
    env.fail.store(true, Ordering::SeqCst);

    env.xray.start();

    assert!(!env.xray.is_connected());
    assert!(
        env.switched_on(),
        "the tunnel stays switched on, so the firewall keeps blocking traffic meant for it"
    );
}

#[test]
fn a_tunnel_that_was_off_stays_off_after_start() {
    let env = env();
    env.xray.start();
    assert!(!env.switched_on());
    assert!(!env.xray.is_connected());
}

#[test]
fn a_tunnel_that_is_on_but_down_can_be_switched_off() {
    let env = connected_env();
    env.fail.store(true, Ordering::SeqCst);
    assert!(env.xray.connect_last().is_err());
    assert!(env.switched_on() && !env.xray.is_connected(), "on but down");

    env.xray.toggle().expect("toggle");
    assert!(!env.switched_on(), "toggling a tunnel that is on but down switches it off");
}

#[test]
fn disconnecting_or_disabling_the_module_still_switches_the_tunnel_off() {
    let env = connected_env();
    env.xray.disconnect();
    assert!(!env.switched_on(), "the user's disconnect switches the tunnel off");

    env.xray.connect_node(&env.node_id, None).expect("connect again");
    env.config
        .set_config_option(pm_xray::CFG_XRAY_ENABLE, serde_json::Value::Bool(false))
        .unwrap();
    assert!(env.xray.connect_last().is_err());
    assert!(!env.switched_on(), "disabling the Xray module switches the tunnel off");
}
