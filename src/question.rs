//! Representation of a DNS question
//!
//! Reference:
//!
//! [4.1.2. Question section format](https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.2)

use crate::domain;
use crate::resource_record::{RecordClass, RecordType};

/// A DNS message question
#[derive(Debug)]
pub struct Question {
    domain: String,
    query_type: RecordType,
    query_class: RecordClass,
}

impl Question {
    pub fn new(domain: String, query_type: RecordType, query_class: RecordClass) -> Self {
        Self {
            domain,
            query_type,
            query_class,
        }
    }

    /// Parses the DNS question from the given byte slice
    pub fn parse(bytes: &[u8], offset: usize) -> anyhow::Result<(Self, usize)> {
        let mut offset = offset;
        let (domain, n_domain_bytes) = domain::decode(bytes, offset);
        offset += n_domain_bytes;

        let query_type = RecordType::try_from([bytes[offset], bytes[offset + 1]])?;
        let query_class = RecordClass::try_from([bytes[offset + 2], bytes[offset + 3]])?;

        let question = Self {
            domain,
            query_type,
            query_class,
        };

        Ok((question, n_domain_bytes + 4))
    }

    pub fn domain(&self) -> &String {
        &self.domain
    }

    pub fn query_type(&self) -> &RecordType {
        &self.query_type
    }

    pub fn query_class(&self) -> &RecordClass {
        &self.query_class
    }
}

impl From<&Question> for Vec<u8> {
    fn from(value: &Question) -> Self {
        let mut encoded = Self::new();
        encoded.append(&mut domain::encode(value.domain()));

        let query_type: [u8; 2] = value.query_type().into();
        encoded.extend_from_slice(&query_type);

        let query_class: [u8; 2] = value.query_class().into();
        encoded.extend_from_slice(&query_class);
        encoded
    }
}
