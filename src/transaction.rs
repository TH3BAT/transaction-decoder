// transaction.rs (modernized educational consensus codec)

use core::fmt;
use std::io::{self, Read};
use sha2::{Digest, Sha256};

/// -------------------------
/// Errors
/// -------------------------
#[derive(Debug)]
pub enum TxError {
    Io(io::Error),
    UnexpectedEof,
    InvalidVarInt,
    InvalidSegwitFlag(u8),
    InvalidWitness,
}

impl From<io::Error> for TxError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            TxError::UnexpectedEof
        } else {
            TxError::Io(e)
        }
    }
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use TxError::*;
        match self {
            Io(e) => write!(f, "io: {e}"),
            UnexpectedEof => write!(f, "unexpected EOF"),
            InvalidVarInt => write!(f, "invalid CompactSize/varint"),
            InvalidSegwitFlag(x) => write!(f, "invalid segwit flag: {x}"),
            InvalidWitness => write!(f, "invalid witness data"),
        }
    }
}

impl std::error::Error for TxError {}

struct CountingRead<R> {
    inner: R,
    count: usize,
}

impl<R: Read> CountingRead<R> {
    fn new(inner: R) -> Self {
        Self { inner, count: 0 }
    }

    fn bytes_read(&self) -> usize {
        self.count
    }
}

impl<R: Read> Read for CountingRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n;
        Ok(n)
    }
}

/// -------------------------
/// Primitive consensus reading
/// -------------------------
fn read_exact<const N: usize>(r: &mut impl Read) -> Result<[u8; N], TxError> {
    let mut b = [0u8; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

fn read_u8(r: &mut impl Read) -> Result<u8, TxError> {
    Ok(read_exact::<1>(r)?[0])
}

fn read_u16_le(r: &mut impl Read) -> Result<u16, TxError> {
    Ok(u16::from_le_bytes(read_exact::<2>(r)?))
}

fn read_u32_le(r: &mut impl Read) -> Result<u32, TxError> {
    Ok(u32::from_le_bytes(read_exact::<4>(r)?))
}

fn read_u64_le(r: &mut impl Read) -> Result<u64, TxError> {
    Ok(u64::from_le_bytes(read_exact::<8>(r)?))
}

/// CompactSize / Bitcoin varint.
fn read_varint(r: &mut impl Read) -> Result<u64, TxError> {
    let n = read_u8(r)?;
    match n {
        0x00..=0xFC => Ok(n as u64),

        0xFD => {
            let v = read_u16_le(r)? as u64;
            if v < 0xFD {
                Err(TxError::InvalidVarInt)
            } else {
                Ok(v)
            }
        }

        0xFE => {
            let v = read_u32_le(r)? as u64;
            if v <= 0xFFFF {
                Err(TxError::InvalidVarInt)
            } else {
                Ok(v)
            }
        }

        0xFF => {
            let v = read_u64_le(r)?;
            if v <= 0xFFFF_FFFF {
                Err(TxError::InvalidVarInt)
            } else {
                Ok(v)
            }
        }
    }
}

fn read_bytes(r: &mut impl Read, len: usize) -> Result<Vec<u8>, TxError> {
    let mut v = vec![0u8; len];
    r.read_exact(&mut v)?;
    Ok(v)
}

fn read_varbytes(r: &mut impl Read) -> Result<Vec<u8>, TxError> {
    let len = read_varint(r)? as usize;
    read_bytes(r, len)
}

/// -------------------------
/// Core types
/// -------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Txid([u8; 32]);

impl Txid {
    pub fn as_bytes(&self) -> &[u8; 32] { &self.0 }

    /// Human txid hex is big-endian display, but internal is bytes as produced by SHA256d.
    pub fn to_hex_be(&self) -> String {
        let mut b = self.0;
        b.reverse();
        hex::encode(b)
    }
}

impl fmt::Display for Txid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex_be())
    }
}

#[derive(Debug, Clone)]
pub struct OutPoint {
    pub txid: Txid,
    pub vout: u32,
}

#[derive(Debug, Clone)]
pub struct TxIn {
    pub previous_output: OutPoint,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Witness,
}

#[derive(Debug, Clone)]
pub struct TxOut {
    pub value_sat: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct Witness(pub Vec<Vec<u8>>);

#[derive(Debug, Clone)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
    pub has_witness: bool,
}

impl Transaction {
    pub fn wtxid(&self) -> Option<Txid> {
        if !self.has_witness {
            return None;
        }
        let raw = self.encode_with_witness();
        Some(sha256d_32(&raw))
    }

    pub fn encode_with_witness(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(256);
        v.extend_from_slice(&self.version.to_le_bytes());

        // segwit marker + flag
        v.push(0x00);
        v.push(0x01);

        // inputs
        write_varint(&mut v, self.inputs.len() as u64);
        for i in &self.inputs {
            v.extend_from_slice(i.previous_output.txid.as_bytes());
            v.extend_from_slice(&i.previous_output.vout.to_le_bytes());
            write_varbytes(&mut v, &i.script_sig);
            v.extend_from_slice(&i.sequence.to_le_bytes());
        }

        // outputs
        write_varint(&mut v, self.outputs.len() as u64);
        for o in &self.outputs {
            v.extend_from_slice(&o.value_sat.to_le_bytes());
            write_varbytes(&mut v, &o.script_pubkey);
        }

        // witness (one per input)
        for i in &self.inputs {
            write_varint(&mut v, i.witness.0.len() as u64);
            for item in &i.witness.0 {
                write_varbytes(&mut v, item);
            }
        }

        // lock_time
        v.extend_from_slice(&self.lock_time.to_le_bytes());
        v
    }

    /// Parse a full raw transaction from bytes (hex decoded before calling).
    pub fn decode(r: impl Read) -> Result<(Self, usize), TxError> {
        let mut r = CountingRead::new(r);
        let version = read_u32_le(&mut r)?;

        // SegWit detection: marker(0x00) + flag(0x01)
        // We need to peek: easiest is read one byte, if 0x00 then read next and decide.
        // If not segwit, that byte is the varint input count prefix.
        let b0 = read_u8(&mut r)?;

        let (has_witness, input_count) = if b0 == 0x00 {
            let flag = read_u8(&mut r)?;
            if flag != 0x01 {
                return Err(TxError::InvalidSegwitFlag(flag));
            }
            (true, read_varint(&mut r)?)
        } else {
            (false, b0 as u64) // because varint for 0..=0xFC is single byte
        };

        let mut inputs = Vec::with_capacity(input_count as usize);
        for _ in 0..input_count {
            let txid_bytes = read_exact::<32>(&mut r)?;
            let vout = read_u32_le(&mut r)?;
            let script_sig = read_varbytes(&mut r)?;
            let sequence = read_u32_le(&mut r)?;
            inputs.push(TxIn {
                previous_output: OutPoint { txid: Txid(txid_bytes), vout },
                script_sig,
                sequence,
                witness: Witness::default(),
            });
        }

        let output_count = read_varint(&mut r)?;
        let mut outputs = Vec::with_capacity(output_count as usize);
        for _ in 0..output_count {
            let value_sat = read_u64_le(&mut r)?;
            let script_pubkey = read_varbytes(&mut r)?;
            outputs.push(TxOut { value_sat, script_pubkey });
        }

        // If segwit, read witnesses: one per input.
        if has_witness {
            for txin in inputs.iter_mut() {
                let n_stack = read_varint(&mut r)? as usize;
                let mut stack = Vec::with_capacity(n_stack);
                for _ in 0..n_stack {
                    let item = read_varbytes(&mut r)?;
                    stack.push(item);
                }
                txin.witness = Witness(stack);
            }

            // Rule-of-thumb sanity: if segwit flagged but all witnesses empty, reject
            if !inputs.is_empty() && inputs.iter().all(|i| i.witness.0.is_empty()) {
                return Err(TxError::InvalidWitness);
            }
        }

        let lock_time = read_u32_le(&mut r)?;

        let tx = Transaction { version, inputs, outputs, lock_time, has_witness };
        Ok((tx, r.bytes_read()))
    }

    /// txid = SHA256d(legacy serialization WITHOUT witness).
    pub fn txid(&self) -> Txid {
        let raw = self.encode_legacy();
        sha256d_32(&raw)
    }

    /// Legacy serialization used for txid hashing.
    pub fn encode_legacy(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(256);
        v.extend_from_slice(&self.version.to_le_bytes());
        write_varint(&mut v, self.inputs.len() as u64);
        for i in &self.inputs {
            v.extend_from_slice(i.previous_output.txid.as_bytes());
            v.extend_from_slice(&i.previous_output.vout.to_le_bytes());
            write_varbytes(&mut v, &i.script_sig);
            v.extend_from_slice(&i.sequence.to_le_bytes());
        }
        write_varint(&mut v, self.outputs.len() as u64);
        for o in &self.outputs {
            v.extend_from_slice(&o.value_sat.to_le_bytes());
            write_varbytes(&mut v, &o.script_pubkey);
        }
        v.extend_from_slice(&self.lock_time.to_le_bytes());
        v
    }
}

/// -------------------------
/// Encoding helpers (minimal)
/// -------------------------
fn write_varint(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xFC => out.push(n as u8),
        0xFD..=0xFFFF => {
            out.push(0xFD);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x10000..=0xFFFF_FFFF => {
            out.push(0xFE);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xFF);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

fn write_varbytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// SHA256d returning 32 bytes
fn sha256d_32(data: &[u8]) -> Txid {
    let h1 = Sha256::digest(data);
    let h2 = Sha256::digest(h1);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h2);
    Txid(out)
}

