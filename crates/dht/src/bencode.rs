use crate::MAX_KRPC_BYTES;
use std::collections::BTreeMap;

const MAX_BENCODE_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bencode {
    Bytes(Vec<u8>),
    Int(i64),
    List(Vec<Bencode>),
    Dict(BTreeMap<Vec<u8>, Bencode>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BencodeError {
    InvalidEncoding,
}

pub struct BencodeParser<'a> {
    input: &'a [u8],
    position: usize,
    strict_dict_order: bool,
}

impl<'a> BencodeParser<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Bencode, BencodeError> {
        Self::parse_with_mode(input, true)
    }

    /// Parses KRPC responses from public Mainline DHT nodes, tolerating unsorted dictionary keys
    /// while still rejecting duplicate keys and malformed bencode syntax.
    pub fn parse_krpc(input: &'a [u8]) -> Result<Bencode, BencodeError> {
        Self::parse_with_mode(input, false)
    }

    fn parse_with_mode(input: &'a [u8], strict_dict_order: bool) -> Result<Bencode, BencodeError> {
        if input.len() > MAX_KRPC_BYTES {
            return Err(BencodeError::InvalidEncoding);
        }
        let mut parser = Self {
            input,
            position: 0,
            strict_dict_order,
        };
        let value = parser.parse_value(0)?;
        if parser.position == input.len() {
            Ok(value)
        } else {
            Err(BencodeError::InvalidEncoding)
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Bencode, BencodeError> {
        if depth > MAX_BENCODE_DEPTH {
            return Err(BencodeError::InvalidEncoding);
        }
        match self.peek() {
            Some(b'i') => self.parse_int(),
            Some(b'l') => self.parse_list(depth),
            Some(b'd') => self.parse_dict(depth),
            Some(b'0'..=b'9') => self.parse_bytes(),
            _ => Err(BencodeError::InvalidEncoding),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.position).copied()
    }

    fn take(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.position += 1;
        Some(byte)
    }

    fn parse_int(&mut self) -> Result<Bencode, BencodeError> {
        self.take().ok_or(BencodeError::InvalidEncoding)?;
        let start = self.position;
        while let Some(byte) = self.peek() {
            if byte == b'e' {
                break;
            }
            self.take();
        }
        let bytes = self
            .input
            .get(start..self.position)
            .ok_or(BencodeError::InvalidEncoding)?;
        if self.take() != Some(b'e') {
            return Err(BencodeError::InvalidEncoding);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| BencodeError::InvalidEncoding)?;
        let value = text
            .parse::<i64>()
            .map_err(|_| BencodeError::InvalidEncoding)?;
        if text.len() > 1 && ((text.starts_with('0')) || (text.starts_with("-0"))) {
            return Err(BencodeError::InvalidEncoding);
        }
        Ok(Bencode::Int(value))
    }

    fn parse_bytes(&mut self) -> Result<Bencode, BencodeError> {
        let start = self.position;
        while let Some(byte) = self.peek() {
            if byte == b':' {
                break;
            }
            if !byte.is_ascii_digit() {
                return Err(BencodeError::InvalidEncoding);
            }
            self.take();
        }
        let length_bytes = self
            .input
            .get(start..self.position)
            .ok_or(BencodeError::InvalidEncoding)?;
        if self.take() != Some(b':') {
            return Err(BencodeError::InvalidEncoding);
        }
        let length_text =
            std::str::from_utf8(length_bytes).map_err(|_| BencodeError::InvalidEncoding)?;
        let length = length_text
            .parse::<usize>()
            .map_err(|_| BencodeError::InvalidEncoding)?;
        if length_bytes.len() > 1 && length_bytes.starts_with(b"0") {
            return Err(BencodeError::InvalidEncoding);
        }
        let end = self
            .position
            .checked_add(length)
            .ok_or(BencodeError::InvalidEncoding)?;
        if end > self.input.len() {
            return Err(BencodeError::InvalidEncoding);
        }
        let bytes = self
            .input
            .get(self.position..end)
            .ok_or(BencodeError::InvalidEncoding)?
            .to_vec();
        self.position = end;
        Ok(Bencode::Bytes(bytes))
    }

    fn parse_list(&mut self, depth: usize) -> Result<Bencode, BencodeError> {
        self.take().ok_or(BencodeError::InvalidEncoding)?;
        let mut values = Vec::new();
        while self.peek() != Some(b'e') {
            if self.peek().is_none() {
                return Err(BencodeError::InvalidEncoding);
            }
            values.push(self.parse_value(depth + 1)?);
        }
        self.take();
        Ok(Bencode::List(values))
    }

    fn parse_dict(&mut self, depth: usize) -> Result<Bencode, BencodeError> {
        self.take().ok_or(BencodeError::InvalidEncoding)?;
        let mut values = BTreeMap::new();
        let mut previous: Option<Vec<u8>> = None;
        while self.peek() != Some(b'e') {
            if self.peek().is_none() {
                return Err(BencodeError::InvalidEncoding);
            }
            let Bencode::Bytes(key) = self.parse_bytes()? else {
                return Err(BencodeError::InvalidEncoding);
            };
            if self.strict_dict_order {
                if previous.as_ref().is_some_and(|old| old >= &key) {
                    return Err(BencodeError::InvalidEncoding);
                }
                previous = Some(key.clone());
            } else if values.contains_key(&key) {
                return Err(BencodeError::InvalidEncoding);
            }
            let value = self.parse_value(depth + 1)?;
            values.insert(key, value);
        }
        self.take();
        Ok(Bencode::Dict(values))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_accepts_valid_bencode_and_rejects_malformed() {
        assert!(BencodeParser::parse(b"d1:ai1ee").is_ok());
        assert!(BencodeParser::parse(b"d1:ai01ee").is_err());
        assert!(BencodeParser::parse(b"d1:zi1e1:ai2ee").is_err());
    }

    #[test]
    fn parser_rejects_oversized_and_deeply_nested_input() {
        assert!(BencodeParser::parse(&vec![b'0'; MAX_KRPC_BYTES + 1]).is_err());
        let mut nested = vec![b'l'; MAX_BENCODE_DEPTH + 2];
        nested.push(b'0');
        nested.push(b':');
        nested.extend(std::iter::repeat_n(b'e', MAX_BENCODE_DEPTH + 2));
        assert!(BencodeParser::parse(&nested).is_err());
    }
}
