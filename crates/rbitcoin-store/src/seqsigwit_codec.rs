//! One store's `seqsigwit` record encoding.
//!
//! Every reader and writer of a `seqsigwit` record goes through the codec its
//! table holds: the append path, the span and batch readers, and the pruned
//! keep files.

use crate::compact_seqsigwit::{decode_rows, BlockEncoder, FetchBody, SeqsigwitRow};
use crate::error::StoreError;
use crate::store_secret::StoreSecret;
use crate::tx_table::{
    check_input_count_fits, check_trailing_zero_pad, encode_seqsigwit_input,
    xor_script_regions_in_input, InputRecord,
};
use crate::ClassAFormat;

#[derive(Clone, Debug)]
pub struct SeqsigwitCodec {
    format: ClassAFormat,
    secret: Option<StoreSecret>,
}

impl SeqsigwitCodec {
    /// Records of a datadir in `format`, XORed with its secret.
    pub fn masked(format: ClassAFormat, secret: StoreSecret) -> Self {
        Self {
            format,
            secret: Some(secret),
        }
    }

    /// Wide records with script and witness bytes as they are. Old keep files
    /// hold such rows.
    pub fn clear() -> Self {
        Self {
            format: ClassAFormat::Wide,
            secret: None,
        }
    }

    pub fn format(&self) -> ClassAFormat {
        self.format
    }

    /// Encoder for records that a body stores one after the other.
    pub fn encoder(&self) -> SeqsigwitEncoder<'_> {
        SeqsigwitEncoder {
            codec: self,
            block: BlockEncoder::default(),
        }
    }

    /// Mask encoded records that a body stores from offset `at`. A wide
    /// record is masked as it is encoded.
    pub fn mask_body(&self, at: u64, records: &mut [u8]) {
        if let (ClassAFormat::Compact, Some(secret)) = (self.format, &self.secret) {
            secret.xor_bytes(at, records);
        }
    }

    /// Inputs of each row of a body whose first record is at `body_start`.
    /// `fetch` reads the body ranges that compact rows refer to and `rows`
    /// does not hold.
    pub fn decode_rows(
        &self,
        rows: &[SeqsigwitRow<'_>],
        body_start: u64,
        fetch: FetchBody<'_>,
    ) -> Result<Vec<Vec<InputRecord>>, StoreError> {
        match self.format {
            ClassAFormat::Wide => rows
                .iter()
                .map(|r| self.decode_wide(r.raw, r.n_in))
                .collect(),
            ClassAFormat::Compact => decode_rows(rows, body_start, self.secret.as_ref(), fetch),
        }
    }

    /// Inputs of one wide record. `n_in` 0 is an unknown count: the walk ends
    /// at the record's zero pad.
    pub fn decode_wide(&self, raw: &[u8], n_in: u32) -> Result<Vec<InputRecord>, StoreError> {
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
        let len = match self.format {
            ClassAFormat::Wide => self
                .format
                .seqsigwit_unit()
                .align_up(record.len().max(1) as u64),
            ClassAFormat::Compact => record.len() as u64,
        };
        let units = self.format.seqsigwit_unit().count(len)?;
        let start = body.len();
        body.extend_from_slice(record);
        body.resize(start + len as usize, 0);
        Ok(units)
    }

    /// Body bytes that `units` locator units cover.
    pub fn units_len(&self, units: u32) -> u64 {
        u64::from(units) * self.format.seqsigwit_unit().bytes()
    }
}

/// Encodes records in the order a body stores them.
pub struct SeqsigwitEncoder<'a> {
    codec: &'a SeqsigwitCodec,
    block: BlockEncoder,
}

impl SeqsigwitEncoder<'_> {
    /// The next record starts a block. No compact record refers to an
    /// earlier one than this.
    pub fn start_block(&mut self) {
        self.block.start_block();
    }

    pub fn encode(&mut self, inputs: &[InputRecord], out: &mut Vec<u8>) {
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
        &mut self,
        sequence: u32,
        script_sig: &[u8],
        witness: impl ExactSizeIterator<Item = &'a [u8]>,
        out: &mut Vec<u8>,
    ) {
        if self.codec.format == ClassAFormat::Compact {
            let witness: Vec<&[u8]> = witness.collect();
            self.block.encode_input(sequence, script_sig, &witness, out);
            return;
        }
        let start = out.len();
        encode_seqsigwit_input(sequence, script_sig, witness, out);
        if let Some(secret) = &self.codec.secret {
            xor_script_regions_in_input(out, start, secret);
        }
    }
}
