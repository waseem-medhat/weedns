//! Utilities for domain names.
//!
//! The encoded form of a domain name consists of each domain label prepended by its length, and the
//! whole encoded domain ends with a zero byte as a terminator making the total length equal to:
//! label lengths + number of labels + 1.
//!
//! Reference:
//!
//! [3.1. Name space definitions](https://datatracker.ietf.org/doc/html/rfc1035#section-3.1)

use anyhow::{Context, bail};

/// Encodes a domain in the format needed in the DNS message.
///
/// # Errors
///
/// - Lengths larger than the limits stated in the RFC (63 for labels and 255 for domains)
pub fn encode(domain: &str) -> anyhow::Result<Vec<u8>> {
    let domain = domain.trim_suffix('.');

    // The added 2 to the length:
    //
    // - 1 for the terminator zero byte
    // - 1 because the length bytes for each label are one more than dots in the string
    //   (assuming we trimmed the trailing dot)
    //
    // e.g., dns.google.com -> 3dns6google3com0
    if domain.len() + 2 > 255 {
        bail!("domain is too long, max is 255");
    }

    let num_labels = 1 + bytecount::count(domain.as_bytes(), b'.');
    let mut encoded = Vec::with_capacity(domain.len() + num_labels + 1);

    for label in domain.split('.') {
        let label_len = match u8::try_from(label.len()) {
            Ok(l) if l <= 63 => l,
            _ => bail!("label is too long, max is 63"),
        };
        encoded.push(label_len);
        encoded.append(&mut label.as_bytes().to_vec());
    }

    encoded.push(0);
    Ok(encoded)
}

/// Decodes a domain from the DNS message bytes, returning the decoded domain `String` and the
/// number of bytes read.
///
/// # Errors
///
/// - Lengths larger than the limits stated in the RFC (63 for labels and 255 for domains)
pub fn decode(bytes: &[u8], start_offset: usize) -> anyhow::Result<(String, usize)> {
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
        if label_len > 63 {
            bail!("label is too long, max is 63");
        }
        let label_bytes = bytes[(offset + 1)..=(offset + label_len as usize)].to_vec();
        let label = String::from_utf8(label_bytes).context("label contains non utf-8 bytes")?;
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
    if domain.len() > 253 {
        bail!("domain is too long, max is 255");
    }

    Ok((domain, parse_offset))
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn encoding() {
        let domain = "dns.google.com";
        let expect = vec![
            0x03, 0x64, 0x6e, 0x73, // dns
            0x06, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, // google
            0x03, 0x63, 0x6f, 0x6d, // com
            0x00,
        ];
        let got = encode(domain);
        assert!(got.is_ok());
        assert_eq!(got.unwrap(), expect);
    }

    #[test]
    fn encoding_trailing_dot() {
        let domain = "dns.google.com.";
        let expect = vec![
            0x03, 0x64, 0x6e, 0x73, // dns
            0x06, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, // google
            0x03, 0x63, 0x6f, 0x6d, // com
            0x00,
        ];
        let got = encode(domain);
        assert!(got.is_ok());
        assert_eq!(got.unwrap(), expect);
    }

    #[test]
    fn encoding_long_valid() {
        // 253 without trailing dots -> encoded into 255 bytes
        let valid = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert!(encode(&valid).is_ok());
    }

    #[test]
    fn encoding_long_valid_trailing_dot() {
        // 254 with trailing dot -> encoded into 255 bytes
        let valid = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
            String::new(),
        ]
        .join(".");
        assert!(encode(&valid).is_ok());
    }

    #[test]
    fn encoding_too_long_domain() {
        // 254 without trailing dots -> encoded into 256 bytes
        let invalid = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62),
        ]
        .join(".");
        assert!(encode(&invalid).is_err());
    }

    #[test]
    fn encoding_too_long_label() {
        // label length > 63
        let invalid = [
            "a".repeat(64),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(59),
        ]
        .join(".");
        assert!(encode(&invalid).is_err());
    }

    #[test]
    fn decoding() {
        let encoded = vec![
            0x03, 0x64, 0x6e, 0x73, // dns
            0x06, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, // google
            0x03, 0x63, 0x6f, 0x6d, // com
            0x00,
        ];
        let expect = String::from("dns.google.com");
        let (decoded, n_bytes) = decode(&encoded, 0).unwrap();
        assert_eq!(decoded, expect);
        assert_eq!(n_bytes, encoded.len());
    }

    #[test]
    fn decoding_ptrs() {
        let encoded = vec![
            0x7, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, // example
            0x3, 0x63, 0x6f, 0x6d, // com
            0x0,  // terminator
            0xa, 0x63, 0x6c, 0x6f, 0x75, 0x64, 0x66, 0x6c, 0x61, 0x72, 0x65, // cloudflare
            0xc0, 0x8, // ptr->com
        ];
        let expect = String::from("example.com");
        let (decoded, n_bytes) = decode(&encoded, 0).unwrap();
        assert_eq!(decoded, expect);
        assert_eq!(n_bytes, 13);

        let expect = String::from("com");
        let (decoded, n_bytes) = decode(&encoded, 24).unwrap();
        assert_eq!(decoded, expect);
        assert_eq!(n_bytes, 2);

        let expect = String::from("cloudflare.com");
        let (decoded, n_bytes) = decode(&encoded, 13).unwrap();
        assert_eq!(decoded, expect);
        assert_eq!(n_bytes, 13);
    }

    #[test]
    fn decoding_long_valid() {}
}
