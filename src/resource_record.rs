//! Representation of resource records, types, and classes
//!
//! Reference:
//!
//! [4.1.3. Resource record format](https://datatracker.ietf.org/doc/html/rfc1035#autoid-43)
use std::{
    fmt::Display,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use anyhow::{Context, anyhow};
use clap::ValueEnum;

use crate::domain;

/// A wrapper around the DNS resource record format to represent different types of records
#[derive(Debug)]
pub enum Record {
    /// A record
    A(ARecord),

    /// AAAA record
    Aaaa(AaaaRecord),

    /// CNAME record
    Cname(CnameRecord),

    /// NS record
    Ns(NsRecord),

    /// SOA record
    Soa(SoaRecord),
}

/// Representation of an A record
///
/// # Reference
///
/// - [A RDATA format](https://datatracker.ietf.org/doc/html/rfc1035#section-3.4.1)
#[derive(Debug)]
pub struct ARecord {
    domain: String,
    ttl: u32,
    address: Ipv4Addr,
}

/// Representation of an NS record
///
/// # Reference
///
/// - [NS RDATA format](https://datatracker.ietf.org/doc/html/rfc1035#section-3.3.11)
#[derive(Debug)]
pub struct NsRecord {
    domain: String,
    ttl: u32,
    ns_domain: String,
}

/// Representation of a CNAME record
///
/// # Reference
///
/// - [CNAME RDATA format](https://datatracker.ietf.org/doc/html/rfc1035#section-3.3.1)
#[derive(Debug)]
pub struct CnameRecord {
    domain: String,
    cname: String,
    ttl: u32,
}

/// Representation of an AAAA record
///
/// # Reference
///
/// - [AAAA data format (RFC 3596)](https://datatracker.ietf.org/doc/html/rfc3596#section-2.2)
#[derive(Debug)]
pub struct AaaaRecord {
    domain: String,
    ttl: u32,
    address: Ipv6Addr,
}

/// Representation of a SOA record
///
/// # Reference
///
/// - [SOA RDATA format](https://datatracker.ietf.org/doc/html/rfc1035#section-3.3.13)
#[derive(Debug)]
pub struct SoaRecord {
    mname: String,
    rname: String,
    ttl: u32,
}

impl Record {
    /// Parses a resource record from the given bytes
    ///
    /// # Errors
    ///
    /// - Unknown or unsupported record type/class
    /// - An unexpected RDATA length when it's known to be fixed (e.g., 4 bytes in A records)
    ///
    /// # Panics
    ///
    /// The function `expect`s a 4-byte TTL
    pub fn from_bytes(bytes: &[u8], record_offset: usize) -> anyhow::Result<(Self, usize)> {
        let mut offset = record_offset;

        let (domain, n_domain_bytes) =
            domain::decode(bytes, offset).context("couldn't decode domain")?;
        offset += n_domain_bytes;

        let record_type = RecordType::try_from([bytes[offset], bytes[offset + 1]])?;
        offset += 2;

        let record_class = RecordClass::try_from([bytes[offset], bytes[offset + 1]])?;
        offset += 2;

        let ttl_bytes = bytes[offset..offset + 4]
            .as_array::<4>()
            .expect("must find ttl bytes");
        let ttl = u32::from_be_bytes(*ttl_bytes);
        offset += 4;

        let data_len = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        offset += 2;

        // data offset might be needed to parse domain names in NS records
        let mut data_offset = offset;
        let data = bytes[offset..(offset + data_len as usize)].to_vec();
        offset += data_len as usize;

        let record = match (record_type, record_class) {
            (RecordType::A, RecordClass::In) => {
                if data_len != 4 {
                    return Err(anyhow!("got A record with data length {data_len}"));
                }
                Self::A(ARecord {
                    domain,
                    address: Ipv4Addr::new(data[0], data[1], data[2], data[3]),
                    ttl,
                })
            }

            (RecordType::Cname, RecordClass::In) => {
                let (cname, _) =
                    domain::decode(bytes, data_offset).context("couldn't decode domain")?;
                Self::Cname(CnameRecord { domain, cname, ttl })
            }

            (RecordType::Aaaa, RecordClass::In) => {
                if data_len != 16 {
                    return Err(anyhow!("got AAAA record with data length {data_len}"));
                }
                let ip_octets: [u8; 16] = data[..16].try_into()?;
                Self::Aaaa(AaaaRecord {
                    domain,
                    address: Ipv6Addr::from_octets(ip_octets),
                    ttl,
                })
            }

            (RecordType::Soa, RecordClass::In) => {
                let (mname, mname_bytes) =
                    domain::decode(bytes, data_offset).context("couldn't decode domain")?;
                data_offset += mname_bytes;
                let (rname, _rname_bytes) =
                    domain::decode(bytes, data_offset).context("couldn't decode domain")?;
                Self::Soa(SoaRecord { mname, rname, ttl })
            }

            (RecordType::Ns, RecordClass::In) => {
                let (ns_domain, _) =
                    domain::decode(bytes, data_offset).context("couldn't decode domain")?;
                Self::Ns(NsRecord {
                    domain,
                    ttl,
                    ns_domain,
                })
            }
        };
        Ok((record, offset - record_offset))
    }

    /// Gets the IP address from the given record
    #[must_use]
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Record::A(ARecord { address, .. }) => Some(IpAddr::V4(*address)),
            Self::Aaaa(AaaaRecord { address, .. }) => Some(IpAddr::V6(*address)),
            Self::Ns(_) | Self::Soa(_) | Self::Cname(_) => None,
        }
    }

    /// Gets the domain name from the given record
    #[must_use]
    pub fn domain(&self) -> &String {
        match self {
            Record::A(ARecord { domain, .. })
            | Self::Aaaa(AaaaRecord { domain, .. })
            | Self::Ns(NsRecord { domain, .. })
            | Self::Cname(CnameRecord { domain, .. }) => domain,
            Record::Soa(SoaRecord { mname, .. }) => mname,
        }
    }

    /// Gets the name server domain name from the given record if it's NS
    #[must_use]
    pub fn ns_domain(&self) -> Option<&String> {
        match self {
            Record::A(_) | Self::Aaaa(_) | Self::Soa(_) | Self::Cname(_) => None,
            Self::Ns(NsRecord { ns_domain, .. }) => Some(ns_domain),
        }
    }
}

impl Display for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Record::A(ARecord {
                domain,
                address,
                ttl,
            }) => write!(f, "{domain}\t{ttl}\tA\t{address}"),
            Record::Aaaa(AaaaRecord {
                domain,
                address,
                ttl,
            }) => write!(f, "{domain}\t{ttl}\tAAAA\t{address}"),
            Record::Cname(CnameRecord { domain, cname, ttl }) => {
                write!(f, "{domain}\t{ttl}\tCNAME\t{cname}")
            }
            Record::Ns(NsRecord {
                domain,
                ns_domain,
                ttl,
            }) => write!(f, "{domain}\t{ttl}\tNS\t{ns_domain}"),
            Record::Soa(SoaRecord { mname, rname, ttl }) => {
                write!(f, "{mname}\t{rname}\t{ttl}\tSOA")
            }
        }
    }
}

/// Type of query or resource record.
///
/// Currently has a subset of TYPE/QTYPE variants and is used interchangeably for both types.
///
/// Reference:
///
/// [3.2.2. TYPE values](https://datatracker.ietf.org/doc/html/rfc1035#section-3.2.2)
#[derive(Clone, Debug, ValueEnum)]
pub enum RecordType {
    /// A record
    A = 1,

    /// NS record
    Ns = 2,

    /// CNAME record
    Cname = 5,

    /// SOA record
    Soa = 6,

    /// AAAA record
    Aaaa = 28,
}

impl TryFrom<[u8; 2]> for RecordType {
    type Error = anyhow::Error;

    fn try_from(value: [u8; 2]) -> anyhow::Result<Self> {
        match value {
            [0, 1] => Ok(Self::A),
            [0, 2] => Ok(Self::Ns),
            [0, 5] => Ok(Self::Cname),
            [0, 6] => Ok(Self::Soa),
            [0, 28] => Ok(Self::Aaaa),
            _ => Err(anyhow!(
                "invalid or unsupported record type: {}",
                u16::from_be_bytes(value)
            )),
        }
    }
}

impl From<&RecordType> for [u8; 2] {
    fn from(value: &RecordType) -> Self {
        (value.clone() as u16).to_be_bytes()
    }
}

impl Display for RecordType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let record_type_str = match self {
            Self::A => "A",
            Self::Ns => "NS",
            Self::Cname => "CNAME",
            Self::Soa => "SOA",
            Self::Aaaa => "AAAA",
        };
        write!(f, "{record_type_str}")
    }
}

/// Class of query or resource record.
///
/// Currently has a subset of CLASS/QCLASS variants and is used interchangeably for both types.
///
/// Reference:
///
/// [3.2.4. CLASS values](https://datatracker.ietf.org/doc/html/rfc1035#section-3.2.4)
#[derive(Clone, Debug)]
pub enum RecordClass {
    /// Internet
    In = 1,
}

impl TryFrom<[u8; 2]> for RecordClass {
    type Error = anyhow::Error;

    fn try_from(value: [u8; 2]) -> anyhow::Result<Self> {
        match value {
            [0, 1] => Ok(Self::In),
            _ => Err(anyhow!(
                "invalid or unsupported record class: {}",
                u16::from_be_bytes(value)
            )),
        }
    }
}

impl From<&RecordClass> for [u8; 2] {
    fn from(value: &RecordClass) -> Self {
        (value.clone() as u16).to_be_bytes()
    }
}
