//! Representation of a DNS header
//!
//! Reference:
//!
//! [4.1.1. Header section format](https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.1)

/// A DNS message header
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, PartialEq)]
pub struct Header {
    /// Identifier (RFC: ID)
    pub id: u16,

    /// Whether the message is a response or a query (RFC: QR)
    pub is_response: bool,

    /// Kind of query (RFC: OPCODE)
    /// Encoded into 4 bits
    pub opcode: u8,

    /// Whether the responding NS is authoritative (RFC: AA)
    pub is_authoritative: bool,

    /// Whether the message was truncated
    pub is_truncated: bool,

    /// Whether the query should be pursued recursively (RFC: RD)
    /// The value in the query gets copied in the response.
    pub recursion_desired: bool,

    /// Whether the responding NS supports recursion (RFC: RA)
    pub recursion_available: bool,

    /// Response code (RFC: RCODE)
    /// Encoded into 4 bits
    pub response_code: u8,

    /// Number of questions (RFC: QDCOUNT)
    pub qd_count: u16,

    /// Number of answers (RFC: ANCOUNT)
    pub an_count: u16,

    /// Number of NS resource records (RFC: NSCOUNT)
    pub ns_count: u16,

    /// Number of additional resource records (RFC: ARCOUNT)
    pub ar_count: u16,
}

impl Header {}

impl From<&[u8; 12]> for Header {
    fn from(value: &[u8; 12]) -> Self {
        const MASK_QR: u8 = 0b1000_0000;
        const MASK_OPCODE: u8 = 0b0111_1000;
        const MASK_AA: u8 = 0b0000_0100;
        const MASK_TC: u8 = 0b0000_0010;
        const MASK_RD: u8 = 0b0000_0001;

        // masks for the 2nd byte of flags
        const MASK_RA: u8 = 0b1000_0000;
        const MASK_RCODE: u8 = 0b0000_1111;

        Self {
            id: u16::from_be_bytes([value[0], value[1]]),

            is_response: (value[2] & MASK_QR) != 0,
            opcode: (value[2] & MASK_OPCODE) << 3,
            is_authoritative: (value[2] & MASK_AA) != 0,
            is_truncated: (value[2] & MASK_TC) != 0,
            recursion_desired: (value[2] & MASK_RD) != 0,

            recursion_available: (value[3] & MASK_RA) != 0,
            response_code: value[3] & MASK_RCODE,

            qd_count: u16::from_be_bytes([value[4], value[5]]),
            an_count: u16::from_be_bytes([value[6], value[7]]),
            ns_count: u16::from_be_bytes([value[8], value[9]]),
            ar_count: u16::from_be_bytes([value[10], value[11]]),
        }
    }
}

impl From<&Header> for [u8; 12] {
    fn from(value: &Header) -> Self {
        let mut encoded = [0u8; 12];
        let mut offset = 0;

        encoded[offset..offset + 2].copy_from_slice(&value.id.to_be_bytes());
        offset += 2;

        let flags_first_byte = (u8::from(value.is_response) << 7)
            + (value.opcode << 3)
            + (u8::from(value.is_authoritative) << 2)
            + (u8::from(value.recursion_desired));
        encoded[offset] = flags_first_byte;
        offset += 1;

        // TODO: remove the assumption that recursion_available is always zero
        let flags_second_byte = value.response_code;
        encoded[offset] = flags_second_byte;
        offset += 1;

        encoded[offset..offset + 2].copy_from_slice(&value.qd_count.to_be_bytes());
        offset += 2;

        encoded[offset..offset + 2].copy_from_slice(&value.an_count.to_be_bytes());
        offset += 2;

        encoded[offset..offset + 2].copy_from_slice(&value.ns_count.to_be_bytes());
        offset += 2;

        encoded[offset..offset + 2].copy_from_slice(&value.ar_count.to_be_bytes());
        encoded
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn header_encoding() {
        let header = &Header {
            id: 0x16,
            is_response: false,
            response_code: 0,
            is_authoritative: false,
            opcode: 0,
            is_truncated: false,
            recursion_desired: true,
            recursion_available: false,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        };
        let expect: [u8; 12] = [
            0x00, 0x16, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let got: [u8; 12] = header.into();
        assert_eq!(expect, got);
    }

    #[test]
    fn header_decoding() {
        let header_bytes = [
            0x00, 0x16, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let expect = Header {
            id: 0x16,
            is_response: false,
            response_code: 0,
            is_authoritative: false,
            opcode: 0,
            is_truncated: false,
            recursion_desired: true,
            recursion_available: false,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        };
        let got = Header::from(&header_bytes);
        assert_eq!(expect, got);
    }
}
