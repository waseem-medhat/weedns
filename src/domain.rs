//! Utilities for domain names.
//!
//! The encoded form of a domain name consists of each domain label prepended by its length, and the
//! whole encoded domain ends with a zero byte as a terminator making the total length equal to:
//! label lengths + number of labels + 1.
//!
//! Reference:
//!
//! [3.1. Name space definitions](https://datatracker.ietf.org/doc/html/rfc1035#section-3.1)

/// Encodes a domain in the format needed in the DNS message.
///
/// # Panics
///
/// The function `expect`s a `u8` length, i.e., at most 255 bytes.
#[must_use]
pub fn encode(domain: &str) -> Vec<u8> {
    let num_labels = 1 + bytecount::count(domain.as_bytes(), b'.');
    let mut encoded = Vec::with_capacity(domain.len() + num_labels + 1);
    for label in domain.split('.') {
        let label_len = u8::try_from(label.len()).expect("label length must fit a u8");
        encoded.push(label_len);
        encoded.append(&mut label.as_bytes().to_vec());
    }
    encoded.push(0);
    encoded
}

/// Decodes a domain from the DNS message bytes, returning the decoded domain `String` and the
/// number of bytes read.
///
/// # Panics
///
/// The function `expect`s the domain to be UTF-8 encoded.
#[must_use]
pub fn decode(bytes: &[u8], start_offset: usize) -> (String, usize) {
    const MASK_PTR_FLAG: u8 = 0b1100_0000;
    const MASK_PTR_VAL: u8 = 0b0011_1111;

    let mut labels = vec![];
    let mut offset = start_offset;

    // We use these to keep track of how many bytes to advance after parsing.
    // Should keep adding to `parse_offset` until a ptr is found.
    let mut parse_offset = 0;
    let mut found_ptr = false;

    while bytes[offset] != 0 {
        let is_ptr = (bytes[offset] & MASK_PTR_FLAG) == MASK_PTR_FLAG;
        if is_ptr {
            let next_offset_bytes = [bytes[offset] & MASK_PTR_VAL, bytes[offset + 1]];
            offset = u16::from_be_bytes(next_offset_bytes) as usize;

            if !found_ptr {
                // This is the first ptr we find
                parse_offset += 2;
                found_ptr = true;
            }
            continue;
        }

        let label_len = bytes[offset];
        let label_bytes = bytes[(offset + 1)..=(offset + label_len as usize)].to_vec();
        let label = String::from_utf8(label_bytes).expect("encoded domain must be utf-8");
        labels.push(label);
        offset += label_len as usize + 1;
        if !found_ptr {
            parse_offset += label_len as usize + 1;
        }
    }

    // Reached the terminator, add 1 to parse offset only if we didn't find a ptr
    if !found_ptr {
        parse_offset += 1;
    }

    let domain = labels.join(".");
    (domain, parse_offset)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn domain_encoding() {
        let domain = "dns.google.com";
        let expect = vec![
            0x03, 0x64, 0x6e, 0x73, // dns
            0x06, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, // google
            0x03, 0x63, 0x6f, 0x6d, // com
            0x00,
        ];
        assert_eq!(encode(domain), expect);
    }

    #[test]
    fn domain_decoding() {
        let encoded = vec![
            0x03, 0x64, 0x6e, 0x73, // dns
            0x06, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, // google
            0x03, 0x63, 0x6f, 0x6d, // com
            0x00,
        ];
        let expect = String::from("dns.google.com");
        let (decoded, n_bytes) = decode(&encoded, 0);
        assert_eq!(decoded, expect);
        assert_eq!(n_bytes, encoded.len());
    }

    #[test]
    fn domain_decoding_with_ptr() {
        let encoded = vec![
            0x7, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, // example
            0x3, 0x63, 0x6f, 0x6d, // com
            0x0,  // terminator
            0xa, 0x63, 0x6c, 0x6f, 0x75, 0x64, 0x66, 0x6c, 0x61, 0x72, 0x65, // cloudflare
            0xc0, 0x8, // ptr->com
        ];
        let expect = String::from("example.com");
        let (decoded, n_bytes) = decode(&encoded, 0);
        assert_eq!(decoded, expect);
        assert_eq!(n_bytes, 13);

        let expect = String::from("com");
        let (decoded, n_bytes) = decode(&encoded, 24);
        assert_eq!(decoded, expect);
        assert_eq!(n_bytes, 2);

        let expect = String::from("cloudflare.com");
        let (decoded, n_bytes) = decode(&encoded, 13);
        assert_eq!(decoded, expect);
        assert_eq!(n_bytes, 13);
    }
}
