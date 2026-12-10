//! Canonical binary encoding.
//!
//! The encoding is deliberately minimal and TLS-presentation-language-like so
//! that independent implementations can reproduce byte-identical encodings
//! (signatures and hashes are computed over these bytes):
//!
//! * integers: fixed width, big-endian (`u8`, `u16`, `u32`, `u64`)
//! * `opaque8/16/32`: length prefix of that width followed by the bytes
//! * `fixed32`: exactly 32 bytes
//! * `list<T>`: `u16` element count followed by the elements
//! * `optional<T>`: `u8` 0 (absent) or 1 (present) followed by T
//!
//! Decoding is strict: every length is bounds-checked against the remaining
//! input, trailing bytes are rejected by `decode_exact`, and booleans/options
//! accept only 0 or 1. There is exactly one valid encoding of every value.

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DecodeError {
    #[error("unexpected end of input")]
    Truncated,
    #[error("trailing bytes after value")]
    TrailingBytes,
    #[error("invalid value: {0}")]
    Invalid(&'static str),
    #[error("limit exceeded: {0}")]
    Limit(&'static str),
}

pub type DResult<T> = Result<T, DecodeError>;

/// Hard cap on list element counts to bound allocation from hostile input.
pub const MAX_LIST: usize = 4096;

#[derive(Default)]
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn fixed32(&mut self, v: &[u8; 32]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }
    pub fn opaque8(&mut self, v: &[u8]) -> &mut Self {
        assert!(v.len() <= u8::MAX as usize, "opaque8 overflow");
        self.u8(v.len() as u8);
        self.buf.extend_from_slice(v);
        self
    }
    pub fn opaque16(&mut self, v: &[u8]) -> &mut Self {
        assert!(v.len() <= u16::MAX as usize, "opaque16 overflow");
        self.u16(v.len() as u16);
        self.buf.extend_from_slice(v);
        self
    }
    pub fn opaque32(&mut self, v: &[u8]) -> &mut Self {
        assert!(v.len() <= u32::MAX as usize, "opaque32 overflow");
        self.u32(v.len() as u32);
        self.buf.extend_from_slice(v);
        self
    }
    pub fn list<T, F: FnMut(&mut Writer, &T)>(&mut self, items: &[T], mut f: F) -> &mut Self {
        assert!(items.len() <= MAX_LIST, "list overflow");
        self.u16(items.len() as u16);
        for it in items {
            f(self, it);
        }
        self
    }
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }
    fn take(&mut self, n: usize) -> DResult<&'a [u8]> {
        if n > self.remaining() {
            return Err(DecodeError::Truncated);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> DResult<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> DResult<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> DResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes(b.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> DResult<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }
    pub fn fixed32(&mut self) -> DResult<[u8; 32]> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    pub fn opaque8(&mut self) -> DResult<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    pub fn opaque16(&mut self) -> DResult<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    pub fn opaque32(&mut self) -> DResult<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    pub fn bool(&mut self) -> DResult<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::Invalid("boolean")),
        }
    }
    pub fn list<T, F: FnMut(&mut Reader<'a>) -> DResult<T>>(&mut self, mut f: F) -> DResult<Vec<T>> {
        let n = self.u16()? as usize;
        if n > MAX_LIST {
            return Err(DecodeError::Limit("list length"));
        }
        // Every element occupies at least one byte; reject impossible counts early.
        if n > self.remaining() {
            return Err(DecodeError::Truncated);
        }
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(f(self)?);
        }
        Ok(v)
    }
    pub fn expect_end(&self) -> DResult<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}

/// Types with a canonical encoding.
pub trait Encode {
    fn encode_to(&self, w: &mut Writer);
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode_to(&mut w);
        w.finish()
    }
}

pub trait Decode: Sized {
    fn decode_from(r: &mut Reader<'_>) -> DResult<Self>;
    /// Decode a complete buffer; trailing bytes are an error.
    fn decode_exact(b: &[u8]) -> DResult<Self> {
        let mut r = Reader::new(b);
        let v = Self::decode_from(&mut r)?;
        r.expect_end()?;
        Ok(v)
    }
}
