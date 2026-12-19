//! Main entry point for `WeeDNS`
mod domain;
mod header;
mod message;
mod question;
mod resolv_conf;
mod resolver;
mod resource_record;

use std::net::SocketAddr;

use clap::Parser;

use crate::{resolver::Resolver, resource_record::RecordType};

#[derive(Parser)]
struct Args {
    /// Domain name to look up
    #[arg()]
    domain: String,

    /// Record type
    #[arg(value_enum, ignore_case = true)]
    record_type: RecordType,

    /// Enable trace mode where the tool sends iterative queries instead of delegating recursion to
    /// the name server
    #[arg(long, default_value_t = false)]
    trace: bool,

    /// Use TCP for the queries
    #[arg(long, default_value_t = false)]
    tcp: bool,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let nameserver_ip = if args.trace {
        let named_root_addrs = resolv_conf::from_named_root();
        SocketAddr::from((named_root_addrs[0], 53))
    } else {
        let resolv_conf_addrs = resolv_conf::from_resolv_conf();
        SocketAddr::from((resolv_conf_addrs[0], 53))
    };

    let mut resolver = Resolver::new(nameserver_ip, args.tcp, args.trace)?;
    let (response, _resp_bytes) = resolver.resolve(&args.domain, &args.record_type)?;

    let res_header = response.header();
    if res_header.is_truncated {
        eprintln!("WARNING: returned message was truncated");
    }

    println!(
        "ID: {}, Questions: {}, Answers: {}, NS: {}, Additional: {}, AA: {}",
        res_header.id,
        res_header.qd_count,
        res_header.an_count,
        res_header.ns_count,
        res_header.ar_count,
        res_header.is_authoritative
    );

    println!("\nQuestions:");
    println!(
        "{}  {}",
        response.question().domain(),
        response.question().query_type()
    );

    if response.answer_records().is_empty() {
        println!("\nAnswer records: <NONE>");
    } else {
        println!("\nAnswer records:");
        for record in response.answer_records() {
            println!("{record}");
        }
    }

    if response.authority_records().is_empty() {
        println!("\nAuthority records: <NONE>");
    } else {
        println!("\nAuthority records:");
        for record in response.authority_records() {
            println!("{record}");
        }
    }

    if response.additional_records().is_empty() {
        println!("\nAdditional records: <NONE>");
    } else {
        println!("\nAdditional records:");
        for record in response.additional_records() {
            println!("{record}");
        }
    }

    Ok(())
}
