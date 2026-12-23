//! Core resolver logic
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
};

use anyhow::{Context, anyhow, bail};

use crate::{
    message::{Query, Response},
    resource_record::{Record, RecordType},
};

/// The main struct responsible for running the queries
pub struct Resolver {
    target: SocketAddr,
    conn: ResolverConn,
    trace: bool,
}

enum ResolverConn {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

impl Resolver {
    /// Creates and configures a new resolver
    ///
    /// # Errors
    ///
    /// Returns an error if the TCP or UDP socket couldn't be created
    pub fn new(addr: SocketAddr, use_tcp: bool, trace: bool) -> anyhow::Result<Self> {
        if use_tcp {
            let stream = TcpStream::connect(addr).context("couldn't connect tcp")?;
            let resolver = Self {
                target: addr,
                conn: ResolverConn::Tcp(stream),
                trace,
            };
            return Ok(resolver);
        }
        let socket = UdpSocket::bind("0.0.0.0:0").context("couldn't bind udp socket")?;
        let resolver = Self {
            target: addr,
            conn: ResolverConn::Udp(socket),
            trace,
        };
        Ok(resolver)
    }

    /// Runs the resolution for the given record inputs
    ///
    /// # Errors
    ///
    /// - TCP/UDP sending/receiving issues
    /// - Parse errors
    /// - Getting no records in a response while in trace mode
    pub fn resolve(
        &mut self,
        domain: &str,
        record_type: &RecordType,
    ) -> anyhow::Result<(Response, usize)> {
        let recursion_desired = !self.trace;
        let message = &Query::new(domain, record_type.clone(), recursion_desired);
        let message_bytes: Vec<u8> = message
            .try_into()
            .context("couldn't encode message bytes")?;

        let resp_bytes = match &mut self.conn {
            ResolverConn::Tcp(stream) => send_tcp_message(&message_bytes, stream)?,
            ResolverConn::Udp(socket) => send_udp_message(&message_bytes, socket, &self.target)?,
        };

        let mut response =
            Response::try_from(resp_bytes.as_slice()).context("couldn't parse response")?;
        println!(
            "response received from {}, size: {} bytes",
            self.target,
            resp_bytes.len(),
        );

        if self.trace {
            loop {
                if !response.answer_records().is_empty() {
                    break;
                }
                if response.authority_records().is_empty() {
                    bail!("both answer and authority sections are empty");
                }

                let authority_record = response
                    .authority_records()
                    .first()
                    .ok_or(anyhow!("no records to pick for next step"))?;

                let Some(authority_ns_domain) = authority_record.ns_domain() else {
                    break;
                };

                let next_ip = response
                    .additional_records()
                    .iter()
                    .find(|rec| rec.domain() == authority_ns_domain && matches!(rec, Record::A(_)))
                    .ok_or(anyhow!("next authority record not found in additionals"))?
                    .ip()
                    .ok_or(anyhow!("next record didn't have an ip addr"))?;

                let mut next_stream =
                    TcpStream::connect((next_ip, 53)).context("couldn't connect tcp")?;

                let resp_bytes = send_tcp_message(&message_bytes, &mut next_stream)?;

                response =
                    Response::try_from(resp_bytes.as_slice()).context("couldn't parse response")?;

                println!(
                    "response received from {}, size: {} bytes",
                    next_ip,
                    resp_bytes.len(),
                );
            }
        }

        Ok((response, resp_bytes.len()))
    }
}

/// Sends the message bytes over UDP and returns a result containing the response bytes
fn send_udp_message(
    message: &[u8],
    socket: &UdpSocket,
    target: &SocketAddr,
) -> anyhow::Result<Vec<u8>> {
    socket
        .send_to(message, target)
        .with_context(|| "couldn't send message")?;

    let mut resp_buf = [0u8; 512];
    let (n_bytes, _) = socket
        .recv_from(&mut resp_buf)
        .with_context(|| "couldn't receive udp response")?;

    Ok(resp_buf[0..n_bytes].to_vec())
}

/// Sends the message bytes over TCP and returns a result containing the response bytes
fn send_tcp_message(message: &[u8], stream: &mut TcpStream) -> anyhow::Result<Vec<u8>> {
    let len_bytes = u16::try_from(message.len())
        .context("message length didn't fit 2 bytes")?
        .to_be_bytes();

    let mut frame = Vec::with_capacity(message.len() + 2);
    frame.extend_from_slice(&len_bytes);
    frame.extend_from_slice(message);
    stream.write_all(&frame)?;

    let mut resp_len_buf = [0u8, 0u8];
    stream.read_exact(&mut resp_len_buf)?;
    let resp_len = u16::from_be_bytes(resp_len_buf);

    let mut resp_buf = vec![0u8; resp_len as usize];
    stream.read_exact(&mut resp_buf)?;

    Ok(resp_buf)
}
