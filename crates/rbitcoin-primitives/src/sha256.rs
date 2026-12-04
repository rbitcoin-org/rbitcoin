//! Hardware-accelerated SHA-256 (x86_64 SHA-NI, aarch64 SHA2) with scalar fallback.
//!
//! Runtime feature detection picks hardware instructions when available and falls
//! back to a portable FIPS 180-4 scalar compression function otherwise.

use std::io;

pub const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Precomputed SHA-256 midstate after `SHA256("TapSighash") || SHA256("TapSighash")`.
pub const TAP_SIGHASH_MIDSTATE: [u32; 8] = [
    0xf504_a425,
    0xd7f8_783b,
    0x1363_868a,
    0xe3e5_5658,
    0x6eee_945d,
    0xbc78_88dd,
    0x02a6_e2c3,
    0x1873_fe9f,
];

/// Precomputed SHA-256 midstate after `SHA256("TapLeaf") || SHA256("TapLeaf")`.
pub const TAP_LEAF_MIDSTATE: [u32; 8] = [
    0x9ce0_e4e6,
    0x7c11_6c39,
    0x38b3_caf2,
    0xc30f_5089,
    0xd3f3_936c,
    0x4763_6e60,
    0x7db3_3eea,
    0xddc6_f0c9,
];

/// Precomputed SHA-256 midstate after `SHA256("TapBranch") || SHA256("TapBranch")`.
pub const TAP_BRANCH_MIDSTATE: [u32; 8] = [
    0x23a8_65a9,
    0xb8a4_0da7,
    0x977c_1e04,
    0xc49e_246f,
    0xb5be_1376,
    0x9d24_c9b7,
    0xb583_b5d4,
    0xa8d2_26d2,
];

/// Precomputed SHA-256 midstate after `SHA256("TapTweak") || SHA256("TapTweak")`.
pub const TAP_TWEAK_MIDSTATE: [u32; 8] = [
    0xd129_a2f3,
    0x701c_655d,
    0x6583_b6c3,
    0xb941_9727,
    0x95f4_e232,
    0x94fd_54f4,
    0xa2ae_8d85,
    0x47ca_590b,
];

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming SHA-256 hasher with `std::io::Write` support for `Encodable`.
#[derive(Clone)]
pub struct Sha256Engine {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256Engine {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Engine {
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    #[inline]
    pub const fn from_midstate(state: [u32; 8], hashed_bytes: u64) -> Self {
        assert!(
            hashed_bytes.is_multiple_of(64),
            "Sha256Engine::from_midstate requires a 64-byte block-aligned length"
        );
        Self {
            state,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: hashed_bytes,
        }
    }

    #[inline]
    pub fn input(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            compress_blocks(&mut self.state, std::slice::from_ref(&block));
            self.buf_len = 0;
            data = &data[need..];
        }
        let (chunks, rem) = data.as_chunks::<64>();
        if !chunks.is_empty() {
            compress_blocks(&mut self.state, chunks);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    #[inline]
    pub fn input_compact_size(&mut self, n: u64) {
        let mut buf = [0u8; 9];
        let len = match n {
            0..=0xfc => {
                buf[0] = n as u8;
                1
            }
            0xfd..=0xffff => {
                buf[0] = 0xfd;
                buf[1..3].copy_from_slice(&(n as u16).to_le_bytes());
                3
            }
            0x1_0000..=0xffff_ffff => {
                buf[0] = 0xfe;
                buf[1..5].copy_from_slice(&(n as u32).to_le_bytes());
                5
            }
            _ => {
                buf[0] = 0xff;
                buf[1..9].copy_from_slice(&n.to_le_bytes());
                9
            }
        };
        self.input(&buf[..len]);
    }

    #[inline]
    pub fn finish(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            compress_blocks(&mut self.state, std::slice::from_ref(&block));
            self.buf[..56].fill(0);
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress_blocks(&mut self.state, std::slice::from_ref(&block));
        state_to_bytes(&self.state)
    }

    #[inline]
    pub fn finish_double(self) -> [u8; 32] {
        let first = self.finish();
        sha256_32(&first)
    }
}

impl io::Write for Sha256Engine {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.input(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[inline]
fn state_to_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *dst = word.to_be_bytes();
    }
    out
}

/// One-shot SHA-256.
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut eng = Sha256Engine::new();
    eng.input(data);
    eng.finish()
}

/// One-shot double SHA-256 (`SHA256(SHA256(data))`).
#[inline]
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = sha256(data);
    sha256_32(&first)
}

/// Specialized SHA-256 of an exact 32-byte digest (single 64-byte compression block).
#[inline]
pub fn sha256_32(data: &[u8; 32]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(data);
    block[32] = 0x80;
    block[62] = 0x01;
    let mut state = SHA256_IV;
    compress_blocks(&mut state, std::slice::from_ref(&block));
    state_to_bytes(&state)
}

/// Specialized SHA-256 of an exact 64-byte input (two compression blocks, constant pad).
#[inline]
pub fn sha256_64(block: &[u8; 64]) -> [u8; 32] {
    const PAD_64: [u8; 64] = {
        let mut p = [0u8; 64];
        p[0] = 0x80;
        p[62] = 0x02;
        p
    };
    let mut state = SHA256_IV;
    compress_blocks(&mut state, &[*block, PAD_64]);
    state_to_bytes(&state)
}

/// Specialized double SHA-256 of an exact 64-byte input (Merkle node / witness commitment).
#[inline]
pub fn sha256d_64(block: &[u8; 64]) -> [u8; 32] {
    let first = sha256_64(block);
    sha256_32(&first)
}

#[inline]
fn compress_blocks(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("sha") && std::arch::is_x86_feature_detected!("sse4.1") {
        // SAFETY: `sha` and `sse4.1` (which implies `ssse3` and `sse2`) were
        // verified by `is_x86_feature_detected!` above.
        unsafe { compress_blocks_x86_shani(state, blocks) };
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if std::arch::is_aarch64_feature_detected!("sha2") {
        // SAFETY: `sha2` (and baseline `neon`) was verified above.
        unsafe { compress_blocks_aarch64_sha2(state, blocks) };
        return;
    }
    compress_blocks_scalar(state, blocks);
}

#[doc(hidden)]
pub fn compress_blocks_scalar(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    for block in blocks {
        let mut w = [0u32; 64];
        for (dst, chunk) in w[..16].iter_mut().zip(block.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sha,sse4.1")]
unsafe fn compress_blocks_x86_shani(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    use std::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_loadu_si128, _mm_setr_epi8,
        _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi32,
        _mm_shuffle_epi8, _mm_storeu_si128,
    };

    #[inline(always)]
    unsafe fn rounds4(s0: &mut __m128i, s1: &mut __m128i, msg: __m128i, k: &[u32]) {
        // SAFETY: `k` has at least 4 elements and caller enabled `sha,sse4.1`.
        unsafe {
            let kv = _mm_loadu_si128(k.as_ptr() as *const __m128i);
            let wk = _mm_add_epi32(msg, kv);
            *s1 = _mm_sha256rnds2_epu32(*s1, *s0, wk);
            let wk_hi = _mm_shuffle_epi32::<0x0e>(wk);
            *s0 = _mm_sha256rnds2_epu32(*s0, *s1, wk_hi);
        }
    }

    #[inline(always)]
    unsafe fn schedule(m0: __m128i, m1: __m128i, m2: __m128i, m3: __m128i) -> __m128i {
        // SAFETY: caller enabled `sha,sse4.1`.
        unsafe {
            let t = _mm_sha256msg1_epu32(m0, m1);
            let t = _mm_add_epi32(t, _mm_alignr_epi8::<4>(m3, m2));
            _mm_sha256msg2_epu32(t, m3)
        }
    }

    // SAFETY: `state` has 8 u32s (32 bytes); each block has 64 bytes; caller verified features.
    unsafe {
        let shuf = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
        let tmp = _mm_shuffle_epi32::<0xb1>(_mm_loadu_si128(state.as_ptr() as *const __m128i));
        let mut s1 =
            _mm_shuffle_epi32::<0x1b>(_mm_loadu_si128(state.as_ptr().add(4) as *const __m128i));
        let mut s0 = _mm_alignr_epi8::<8>(tmp, s1);
        s1 = _mm_blend_epi16::<0xf0>(s1, tmp);

        for block in blocks {
            let abef_save = s0;
            let cdgh_save = s1;
            let ptr = block.as_ptr();
            let mut m0 = _mm_shuffle_epi8(_mm_loadu_si128(ptr as *const __m128i), shuf);
            let mut m1 = _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(16) as *const __m128i), shuf);
            let mut m2 = _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(32) as *const __m128i), shuf);
            let mut m3 = _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(48) as *const __m128i), shuf);

            rounds4(&mut s0, &mut s1, m0, &K[0..4]);
            rounds4(&mut s0, &mut s1, m1, &K[4..8]);
            rounds4(&mut s0, &mut s1, m2, &K[8..12]);
            rounds4(&mut s0, &mut s1, m3, &K[12..16]);

            for base in (16..64).step_by(16) {
                m0 = schedule(m0, m1, m2, m3);
                rounds4(&mut s0, &mut s1, m0, &K[base..base + 4]);
                m1 = schedule(m1, m2, m3, m0);
                rounds4(&mut s0, &mut s1, m1, &K[base + 4..base + 8]);
                m2 = schedule(m2, m3, m0, m1);
                rounds4(&mut s0, &mut s1, m2, &K[base + 8..base + 12]);
                m3 = schedule(m3, m0, m1, m2);
                rounds4(&mut s0, &mut s1, m3, &K[base + 12..base + 16]);
            }

            s0 = _mm_add_epi32(s0, abef_save);
            s1 = _mm_add_epi32(s1, cdgh_save);
        }

        let tmp = _mm_shuffle_epi32::<0x1b>(s0);
        let s1_shuf = _mm_shuffle_epi32::<0xb1>(s1);
        let abcd = _mm_blend_epi16::<0xf0>(tmp, s1_shuf);
        let efgh = _mm_alignr_epi8::<8>(s1_shuf, tmp);
        _mm_storeu_si128(state.as_mut_ptr() as *mut __m128i, abcd);
        _mm_storeu_si128(state.as_mut_ptr().add(4) as *mut __m128i, efgh);
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
unsafe fn compress_blocks_aarch64_sha2(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    use std::arch::aarch64::{
        uint32x4_t, vaddq_u32, vld1q_u32, vld1q_u8, vreinterpretq_u32_u8, vrev32q_u8,
        vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
    };

    #[inline(always)]
    unsafe fn rounds4(abcd: &mut uint32x4_t, efgh: &mut uint32x4_t, msg: uint32x4_t, k: &[u32]) {
        // SAFETY: `k` has at least 4 elements and caller enabled `sha2`.
        unsafe {
            let wk = vaddq_u32(msg, vld1q_u32(k.as_ptr()));
            let prev_abcd = *abcd;
            *abcd = vsha256hq_u32(*abcd, *efgh, wk);
            *efgh = vsha256h2q_u32(*efgh, prev_abcd, wk);
        }
    }

    #[inline(always)]
    unsafe fn load_be(ptr: *const u8) -> uint32x4_t {
        // SAFETY: caller passes a valid 16-byte pointer within the 64-byte block.
        unsafe { vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr))) }
    }

    // SAFETY: `state` has 8 u32s; each block has 64 bytes; caller verified `sha2`.
    unsafe {
        let mut abcd = vld1q_u32(state.as_ptr());
        let mut efgh = vld1q_u32(state.as_ptr().add(4));
        for block in blocks {
            let abcd_save = abcd;
            let efgh_save = efgh;
            let ptr = block.as_ptr();
            let mut m0 = load_be(ptr);
            let mut m1 = load_be(ptr.add(16));
            let mut m2 = load_be(ptr.add(32));
            let mut m3 = load_be(ptr.add(48));

            rounds4(&mut abcd, &mut efgh, m0, &K[0..4]);
            rounds4(&mut abcd, &mut efgh, m1, &K[4..8]);
            rounds4(&mut abcd, &mut efgh, m2, &K[8..12]);
            rounds4(&mut abcd, &mut efgh, m3, &K[12..16]);

            for base in (16..64).step_by(16) {
                m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
                rounds4(&mut abcd, &mut efgh, m0, &K[base..base + 4]);
                m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
                rounds4(&mut abcd, &mut efgh, m1, &K[base + 4..base + 8]);
                m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
                rounds4(&mut abcd, &mut efgh, m2, &K[base + 8..base + 12]);
                m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
                rounds4(&mut abcd, &mut efgh, m3, &K[base + 12..base + 16]);
            }

            abcd = vaddq_u32(abcd, abcd_save);
            efgh = vaddq_u32(efgh, efgh_save);
        }
        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
    }
}
