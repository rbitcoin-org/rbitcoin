//! One store's `seqsigwit` record encoding.
//!
//! Every reader and writer of a `seqsigwit` record goes through the codec its
//! table holds: the append path, the span and batch readers, and the pruned
//! keep files.

use crate::delta_loc::IDX_STRIDE;
use crate::error::StoreError;
use crate::store_secret::StoreSecret;
use crate::tx_table::{
    check_input_count_fits, check_trailing_zero_pad, encode_seqsigwit_input,
    xor_script_regions_in_input, InputRecord,
};

#[derive(Clone, Debug)]
pub struct SeqsigwitCodec {
    secret: Option<StoreSecret>,
}

impl SeqsigwitCodec {
    /// Script and witness bytes XORed with the datadir secret.
    pub fn masked(secret: StoreSecret) -> Self {
        Self {
            secret: Some(secret),
        }
    }

    /// Script and witness bytes as they are. Old keep files hold such rows.
    pub fn clear() -> Self {
        Self { secret: None }
    }

    pub fn encode(&self, inputs: &[InputRecord], out: &mut Vec<u8>) {
        for r in inputs {
            self.encode_input(
                r.sequence,
                &r.script_sig,
                r.witness.iter().map(Vec::as_slice),
                out,
            );
        }
    }

    /// Append one input. A record is its inputs in vin order.
    pub fn encode_input<'a>(
        &self,
        sequence: u32,
        script_sig: &[u8],
        witness: impl ExactSizeIterator<Item = &'a [u8]>,
        out: &mut Vec<u8>,
    ) {
        let start = out.len();
        encode_seqsigwit_input(sequence, script_sig, witness, out);
        if let Some(secret) = &self.secret {
            xor_script_regions_in_input(out, start, secret);
        }
    }

    /// Inputs of one record. `n_in` 0 is an unknown count: the walk ends at
    /// the record's zero pad.
    pub fn decode(&self, raw: &[u8], n_in: u32) -> Result<Vec<InputRecord>, StoreError> {
        check_input_count_fits(raw, n_in)?;
        let mut inputs = Vec::with_capacity(n_in as usize);
        let mut off = 0usize;
        loop {
            let done = match n_in {
                0 => raw[off..].iter().all(|&b| b == 0),
                n => inputs.len() == n as usize,
            };
            if done {
                break;
            }
            let (rec, used) = InputRecord::decode_at(&raw[off..])?;
            off += used;
            inputs.push(rec);
        }
        check_trailing_zero_pad(raw, off)?;
        if let Some(secret) = &self.secret {
            for inp in &mut inputs {
                secret.xor_bytes(0, &mut inp.script_sig);
                for (wi, item) in inp.witness.iter_mut().enumerate() {
                    secret.xor_bytes(u64::from(wi as u32).saturating_add(1) << 16, item);
                }
            }
        }
        Ok(inputs)
    }

    /// Append `record` to a body as the stem stores it, and return its
    /// length in locator units.
    pub fn append_record(&self, record: &[u8], body: &mut Vec<u8>) -> Result<u32, StoreError> {
        let len = (record.len().max(1) as u64).next_multiple_of(IDX_STRIDE);
        let units = u32::try_from(len / IDX_STRIDE)
            .map_err(|_| StoreError::Corrupt("invariant: loc strides"))?;
        let start = body.len();
        body.extend_from_slice(record);
        body.resize(start + len as usize, 0);
        Ok(units)
    }

    /// Body bytes that `units` locator units cover.
    pub fn units_len(&self, units: u32) -> u64 {
        u64::from(units) * IDX_STRIDE
    }
}
