//! The resolver reports the local port of each of its own DNS sockets before
//! the first packet leaves, and withdraws the report afterwards, so the
//! firewall does not redirect its queries to the operating system's DNS
//! servers back into Portmaster as rogue queries (Go: pre-authenticated ports).
//!
//! One test per file: the authorizer is process-wide.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use pm_resolver::local_port::{
    set_local_port_authorizer, LocalPortAuthorizer, PROTOCOL_TCP, PROTOCOL_UDP,
};
use pm_resolver::*;

#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<(&'static str, u8, u16)>>,
}

impl LocalPortAuthorizer for Recorder {
    fn authorize(&self, protocol: u8, port: u16) {
        self.calls.lock().unwrap().push(("authorize", protocol, port));
    }
    fn release(&self, protocol: u8, port: u16) {
        self.calls.lock().unwrap().push(("release", protocol, port));
    }
}

fn response(query: &Message) -> Message {
    let mut resp = Message::new(query.id, MessageType::Response, OpCode::Query);
    resp.metadata.response_code = ResponseCode::NoError;
    if let Some(q) = query.queries.first() {
        resp.add_query(q.clone());
        resp.add_answer(Record::from_rdata(q.name.clone(), 60, RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))));
    }
    resp
}

#[tokio::test]
async fn plain_and_tcp_queries_report_their_local_port_before_sending() {
    let recorder = Arc::new(Recorder::default());
    set_local_port_authorizer(recorder.clone());

    // UDP: the port must already be reported when the query arrives.
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let seen = recorder.clone();
    let udp_server = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let (len, client) = server.recv_from(&mut buf).await.unwrap();
        let reported_before = seen.calls.lock().unwrap().clone();
        let query = Message::from_vec(&buf[..len]).unwrap();
        server.send_to(&response(&query).to_vec().unwrap(), client).await.unwrap();
        (client.port(), reported_before)
    });
    let (res, _) = create_resolver(&format!("dns://{server_addr}"), SERVER_SOURCE_CONFIGURED).unwrap();
    PlainResolver::new(res.unwrap()).query(Query::a("example.com")).await.unwrap();
    let (udp_port, reported_before) = udp_server.await.unwrap();
    assert!(
        reported_before.contains(&("authorize", PROTOCOL_UDP, udp_port)),
        "UDP port {udp_port} not reported before the first packet: {reported_before:?}"
    );
    assert!(recorder.calls.lock().unwrap().contains(&("release", PROTOCOL_UDP, udp_port)));

    // TCP: same, checked when the connection arrives.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let seen = recorder.clone();
    let tcp_server = tokio::spawn(async move {
        let (mut stream, client) = listener.accept().await.unwrap();
        let reported_before = seen.calls.lock().unwrap().clone();
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await.unwrap();
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut buf).await.unwrap();
        let wire = response(&Message::from_vec(&buf).unwrap()).to_vec().unwrap();
        stream.write_all(&(wire.len() as u16).to_be_bytes()).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        (client.port(), reported_before)
    });
    let (res, _) = create_resolver(&format!("tcp://{tcp_addr}"), SERVER_SOURCE_CONFIGURED).unwrap();
    TcpResolver::new_tcp(res.unwrap()).query(Query::a("example.com")).await.unwrap();
    let (tcp_port, reported_before) = tcp_server.await.unwrap();
    assert!(
        reported_before.contains(&("authorize", PROTOCOL_TCP, tcp_port)),
        "TCP port {tcp_port} not reported before connecting: {reported_before:?}"
    );
    assert!(recorder.calls.lock().unwrap().contains(&("release", PROTOCOL_TCP, tcp_port)));
}
