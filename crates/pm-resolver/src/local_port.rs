//! Authorization of the resolver's own local ports, like Go
//! `resolver.SetLocalAddrFactory` together with the firewall's pre-authenticated
//! ports (`firewall/preauth.go`).
//!
//! The firewall redirects every outgoing DNS query on port 53 that is not
//! addressed to Portmaster's own nameserver back to that nameserver, to catch
//! apps that try to skip it. Queries the resolver itself sends to the
//! operating system's DNS servers must not be caught by that, or they would
//! loop back into Portmaster. Like Go, the resolver reports the local port of
//! each socket it opens before the first packet leaves, and the firewall
//! treats the first packet from that port as Portmaster's own. The report is
//! withdrawn again once the socket is done, so a port that was never used
//! cannot vouch for another program later.

use std::sync::{Arc, RwLock};

/// IP protocol number of TCP.
pub const PROTOCOL_TCP: u8 = 6;
/// IP protocol number of UDP.
pub const PROTOCOL_UDP: u8 = 17;

/// Receives the local ports of the resolver's sockets.
pub trait LocalPortAuthorizer: Send + Sync {
    /// The resolver is about to send from this local port.
    fn authorize(&self, protocol: u8, port: u16);
    /// The socket is done; drop the authorization if it was not used.
    fn release(&self, protocol: u8, port: u16);
}

static AUTHORIZER: RwLock<Option<Arc<dyn LocalPortAuthorizer>>> = RwLock::new(None);

/// Installs the authorizer, normally the firewall's pre-authenticated ports.
pub fn set_local_port_authorizer(authorizer: Arc<dyn LocalPortAuthorizer>) {
    *AUTHORIZER.write().unwrap_or_else(|error| error.into_inner()) = Some(authorizer);
}

/// Removes the authorizer (used by tests).
pub fn clear_local_port_authorizer() {
    *AUTHORIZER.write().unwrap_or_else(|error| error.into_inner()) = None;
}

fn current() -> Option<Arc<dyn LocalPortAuthorizer>> {
    AUTHORIZER
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone()
}

/// Authorizes a local port and releases it again when dropped.
pub(crate) struct AuthorizedPort {
    protocol: u8,
    port: u16,
    authorizer: Option<Arc<dyn LocalPortAuthorizer>>,
}

impl AuthorizedPort {
    pub(crate) fn new(protocol: u8, port: u16) -> AuthorizedPort {
        let authorizer = current();
        if let Some(authorizer) = &authorizer {
            authorizer.authorize(protocol, port);
        }
        AuthorizedPort {
            protocol,
            port,
            authorizer,
        }
    }
}

impl Drop for AuthorizedPort {
    fn drop(&mut self) {
        if let Some(authorizer) = &self.authorizer {
            authorizer.release(self.protocol, self.port);
        }
    }
}
