//! Representation of DNS messages
//!
//! The main message struct that matches the RFC is kept private, while exporting wrappers that
//! represent DNS queries and responses.
//!
//! Reference:
//!
//! [4.1. Messages Format](https://datatracker.ietf.org/doc/html/rfc1035#section-4.1)

use anyhow::{Context, anyhow};

use crate::header::Header;
use crate::question::Question;
use crate::resource_record::{Record, RecordClass, RecordType};

/// A wrapper for the DNS message format that represents a query
#[derive(Debug)]
pub struct Query {
    message: Message,
}

impl Query {
    /// Constructs a new DNS query
    #[must_use]
    pub fn new(domain: &str, query_type: RecordType, recursion_desired: bool) -> Self {
        let id: u16 = rand::random();
        let header = Header {
            id,
            is_response: false,
            response_code: 0,
            is_authoritative: false,
            opcode: 0,
            is_truncated: false,
            recursion_desired,
            recursion_available: false,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        };

        let question = Question::new(String::from(domain), query_type, RecordClass::In);

        let message = Message {
            header,
            question,
            answer_records: vec![],
            authority_records: vec![],
            additional_records: vec![],
        };

        Self { message }
    }

    fn message(&self) -> &Message {
        &self.message
    }
}

impl TryFrom<&Query> for Vec<u8> {
    type Error = anyhow::Error;

    fn try_from(value: &Query) -> anyhow::Result<Self> {
        value.message().try_into()
    }
}

/// A wrapper for the DNS message format that represents a response
#[derive(Debug)]
pub struct Response {
    message: Message,
}

impl Response {
    /// Gets the response header
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.message.header
    }

    /// Gets the question from the response
    #[must_use]
    pub fn question(&self) -> &Question {
        &self.message.question
    }

    /// Gets the answer records from the response
    #[must_use]
    pub fn answer_records(&self) -> &[Record] {
        &self.message.answer_records
    }

    /// Gets the authority records from the response
    #[must_use]
    pub fn authority_records(&self) -> &[Record] {
        &self.message.authority_records
    }

    /// Gets the additional records from the response
    #[must_use]
    pub fn additional_records(&self) -> &[Record] {
        &self.message.additional_records
    }
}

impl TryFrom<&[u8]> for Response {
    type Error = anyhow::Error;

    fn try_from(value: &[u8]) -> anyhow::Result<Self> {
        let message = Message::try_from(value)?;
        Ok(Self { message })
    }
}

/// A DNS message
#[derive(Debug)]
struct Message {
    header: Header,
    question: Question,
    answer_records: Vec<Record>,
    authority_records: Vec<Record>,
    additional_records: Vec<Record>,
}

impl TryFrom<&[u8]> for Message {
    type Error = anyhow::Error;

    fn try_from(value: &[u8]) -> anyhow::Result<Self> {
        let header_bytes = value[..12]
            .as_array()
            .ok_or(anyhow!("there must be 12 bytes for the header"))?;
        let header = Header::from(header_bytes);
        let mut offset = 12;

        let (question, n_question_bytes) =
            Question::parse(value, offset).context("couldn't parse question")?;
        offset += n_question_bytes;

        let answer_count = header.an_count as usize;
        let mut answer_records = Vec::with_capacity(answer_count);
        for _ in 0..answer_count {
            if value.get(offset).is_none() {
                break;
            }
            let (record, n_record_bytes) = Record::from_bytes(value, offset)?;
            answer_records.push(record);
            offset += n_record_bytes;
        }

        let authority_count = header.ns_count as usize;
        let mut authority_records = Vec::with_capacity(authority_count);
        for _ in 0..authority_count {
            if value.get(offset).is_none() {
                break;
            }
            let (record, n_record_bytes) = Record::from_bytes(value, offset)?;
            authority_records.push(record);
            offset += n_record_bytes;
        }

        let additional_count = header.ar_count as usize;
        let mut additional_records = Vec::with_capacity(additional_count);
        for _ in 0..additional_count {
            if value.get(offset).is_none() {
                break;
            }
            let (record, n_record_bytes) = Record::from_bytes(value, offset)?;
            additional_records.push(record);
            offset += n_record_bytes;
        }

        let message = Self {
            header,
            question,
            answer_records,
            authority_records,
            additional_records,
        };

        Ok(message)
    }
}

impl TryFrom<&Message> for Vec<u8> {
    type Error = anyhow::Error;

    fn try_from(value: &Message) -> anyhow::Result<Self> {
        let mut encoded = Self::with_capacity(96);

        let header_bytes: [u8; 12] = (&value.header).into();
        encoded.extend_from_slice(&header_bytes);

        let mut question_bytes: Vec<u8> = (&value.question).try_into()?;
        encoded.append(&mut question_bytes);
        Ok(encoded)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn query_encoding() {
        let expect = [
            0x00, 0x16, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x64,
            0x6e, 0x73, 0x06, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
            0x00, 0x01, 0x00, 0x01,
        ];
        let query: Vec<u8> = (&Query::new("dns.google.com", RecordType::A, true))
            .try_into()
            .unwrap();
        assert_eq!(query[2..], expect[2..]);
    }
}
