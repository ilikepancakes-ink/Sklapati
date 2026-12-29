// SPDX-License-Identifier: GPL-3.0-only
//! Canonical DEX Modified UTF-8 decoding and UTF-16 lexical comparison.

use crate::error::{Error, Result};

pub fn decode_mutf8(bytes: &[u8], file_offset: usize) -> Result<Vec<u16>> {
    let mut out = Vec::with_capacity(bytes.len().min(4096));
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        match b0 {
            0x01..=0x7f => {
                out.push(u16::from(b0));
                i += 1;
            }
            0xc0..=0xdf => {
                if i + 1 >= bytes.len() || (bytes[i + 1] & 0xc0) != 0x80 {
                    return Err(Error::format(
                        file_offset + i,
                        "truncated or non-continuation MUTF-8 sequence",
                    ));
                }
                let unit = (u16::from(b0 & 0x1f) << 6) | u16::from(bytes[i + 1] & 0x3f);
                if unit != 0 && unit < 0x80 {
                    return Err(Error::format(
                        file_offset + i,
                        "overlong 2-byte MUTF-8 sequence",
                    ));
                }
                out.push(unit);
                i += 2;
            }
            0xe0..=0xef => {
                if i + 2 >= bytes.len()
                    || (bytes[i + 1] & 0xc0) != 0x80
                    || (bytes[i + 2] & 0xc0) != 0x80
                {
                    return Err(Error::format(
                        file_offset + i,
                        "truncated or non-continuation 3-byte MUTF-8 sequence",
                    ));
                }
                let unit = (u16::from(b0 & 0x0f) << 12)
                    | (u16::from(bytes[i + 1] & 0x3f) << 6)
                    | u16::from(bytes[i + 2] & 0x3f);
                if unit < 0x800 {
                    return Err(Error::format(
                        file_offset + i,
                        "overlong 3-byte MUTF-8 sequence",
                    ));
                }
                out.push(unit);
                i += 3;
            }
            _ => {
                return Err(Error::format(
                    file_offset + i,
                    format!("invalid MUTF-8 leading byte {b0:#x}"),
                ))
            }
        }
    }
    Ok(out)
}

pub fn utf16_to_lossy(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutf8_nul_supplementary_and_overlong_rules() {
        assert_eq!(decode_mutf8(&[0xc0, 0x80], 0).unwrap(), vec![0]);
        let units: Vec<u16> = "😀".encode_utf16().collect();
        assert_eq!(units, vec![0xd83d, 0xde00]);
        let mut enc = Vec::new();
        for u in units {
            enc.extend_from_slice(&[
                0xe0 | (u >> 12) as u8,
                0x80 | ((u >> 6) & 0x3f) as u8,
                0x80 | (u & 0x3f) as u8,
            ]);
        }
        assert_eq!(decode_mutf8(&enc, 0).unwrap(), vec![0xd83d, 0xde00]);
        assert!(decode_mutf8(&[0], 0).is_err());
        assert!(decode_mutf8(&[0xc1, 0x81], 0).is_err());
        assert!(decode_mutf8(&[0xe0, 0x80, 0x80], 0).is_err());
        assert!(decode_mutf8(&[0xf0, 0x9f, 0x98, 0x80], 0).is_err());
    }
}
