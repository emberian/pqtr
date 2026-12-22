//! GF(2)-linear maps on bytes and on 16-bit words, applied to whole slices.
//!
//! Multiplication by a fixed element of GF(2^w) is such a map, so this is
//! the kernel of every binary field in the tree: [crate::gf16] uses
//! [Map16], and a field of 8 or 10 bits builds its map from its own
//! products. The map is public and the data may be secret. The vector
//! kernels look up the data's nibbles in 16-entry tables held in registers;
//! the portable code masks and XORs the images of the sixteen bits. Neither
//! indexes memory by the data or branches on it.

use crate::simd;

macro_rules! map {
    ($(#[$doc:meta])* $name:ident, $word:ty, $bits:literal, $tables:literal, $kernel:path) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name {
            columns: [$word; $bits],
            /// Byte `t % (word bytes)` of the image of `v << 4 (t / (word bytes))`
            /// is `tables[t][v]`.
            tables: [[u8; 16]; $tables],
        }

        impl $name {
            /// The map that sends the word with only bit `k` set to
            /// `columns[k]`.
            #[inline]
            pub fn new(columns: [$word; $bits]) -> Self {
                let mut tables = [[0; 16]; $tables];
                let nibbles = tables.chunks_exact_mut(size_of::<$word>());
                for (tables, c) in nibbles.zip(columns.chunks_exact(4)) {
                    let mut image: [$word; 16] = [0; 16];
                    for b in 0..4 {
                        for i in 0..1 << b {
                            image[i | 1 << b] = image[i] ^ c[b];
                        }
                    }
                    for (byte, table) in tables.iter_mut().enumerate() {
                        for (t, w) in table.iter_mut().zip(image) {
                            *t = w.to_le_bytes()[byte];
                        }
                    }
                }
                $name { columns, tables }
            }

            /// `dst[i] ^= M(src[i])`.
            ///
            /// # Panics
            /// If the lengths differ.
            #[inline]
            pub fn add_to(&self, src: &[$word], dst: &mut [$word]) {
                assert_eq!(src.len(), dst.len());
                let done = $kernel(&self.tables, simd::Xor::Data(src), dst);
                self.add_to_portable(&src[done..], &mut dst[done..]);
            }

            /// `acc[i] = M(acc[i]) ^ add[i]`: one Horner step on all lanes.
            ///
            /// # Panics
            /// If the lengths differ.
            #[inline]
            pub fn horner_step(&self, acc: &mut [$word], add: &[$word]) {
                assert_eq!(acc.len(), add.len());
                let done = $kernel(&self.tables, simd::Xor::Accumulator(add), acc);
                self.horner_step_portable(&mut acc[done..], &add[done..]);
            }

            /// `M(x)`.
            #[inline]
            pub fn apply(&self, x: $word) -> $word {
                self.columns.iter().enumerate().fold(0, |z, (bit, &c)| {
                    z ^ (c & <$word>::MIN.wrapping_sub((x >> bit) & 1))
                })
            }

            /// `M` on sixteen lanes, bit by bit over all of them, which is
            /// the order a compiler turns into vector code.
            #[inline(always)]
            fn lanes(&self, x: &[$word; 16]) -> [$word; 16] {
                let mut z = [0; 16];
                for (bit, &c) in self.columns.iter().enumerate() {
                    for (z, &x) in z.iter_mut().zip(x) {
                        *z ^= c & <$word>::MIN.wrapping_sub((x >> bit) & 1);
                    }
                }
                z
            }

            fn add_to_portable(&self, src: &[$word], dst: &mut [$word]) {
                let (src, src_tail) = src.as_chunks::<16>();
                let (dst, dst_tail) = dst.as_chunks_mut::<16>();
                for (d, s) in dst.iter_mut().zip(src) {
                    for (d, m) in d.iter_mut().zip(self.lanes(s)) {
                        *d ^= m;
                    }
                }
                for (d, &s) in dst_tail.iter_mut().zip(src_tail) {
                    *d ^= self.apply(s);
                }
            }

            fn horner_step_portable(&self, acc: &mut [$word], add: &[$word]) {
                let (acc, acc_tail) = acc.as_chunks_mut::<16>();
                let (add, add_tail) = add.as_chunks::<16>();
                for (a, c) in acc.iter_mut().zip(add) {
                    let m = self.lanes(a);
                    for (a, (m, &c)) in a.iter_mut().zip(m.into_iter().zip(c)) {
                        *a = m ^ c;
                    }
                }
                for (a, &c) in acc_tail.iter_mut().zip(add_tail) {
                    *a = self.apply(*a) ^ c;
                }
            }
        }
    };
}

map!(
    /// A GF(2)-linear map on bytes.
    Map8, u8, 8, 2, simd::map8
);
map!(
    /// A GF(2)-linear map on 16-bit words.
    Map16, u16, 16, 8, simd::map16
);

#[cfg(test)]
mod tests {
    use super::*;

    fn rng(seed: u64) -> impl FnMut() -> u64 {
        let mut s = seed | 1;
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
    }

    macro_rules! check {
        ($test:ident, $map:ident, $word:ty, $bits:literal) => {
            /// The dispatched operations against the definition, bit by bit,
            /// on every remainder of the vector widths and at offsets that
            /// are not aligned to a vector.
            #[test]
            fn $test() {
                let mut next = rng($bits);
                for len in 0..=99usize {
                    let columns: [$word; $bits] = std::array::from_fn(|_| (next() >> 40) as $word);
                    let map = $map::new(columns);
                    let image = |x: $word| {
                        let mut y = 0;
                        for (k, c) in columns.iter().enumerate() {
                            if x >> k & 1 == 1 {
                                y ^= c;
                            }
                        }
                        y
                    };
                    let mut draw =
                        |n| -> Vec<$word> { (0..n).map(|_| (next() >> 40) as $word).collect() };
                    let (a, b) = (draw(len + 1), draw(len + 1));
                    for from in 0..2.min(len + 1) {
                        let (a, b) = (&a[from..], &b[from..]);
                        let want: Vec<_> = a.iter().zip(b).map(|(&x, &y)| image(x) ^ y).collect();
                        let mut dst = b.to_vec();
                        map.add_to(a, &mut dst);
                        assert_eq!(dst, want, "len {len}");
                        let mut acc = a.to_vec();
                        map.horner_step(&mut acc, b);
                        assert_eq!(acc, want, "len {len}");
                        let mut dst = b.to_vec();
                        map.add_to_portable(a, &mut dst);
                        assert_eq!(dst, want);
                        let mut acc = a.to_vec();
                        map.horner_step_portable(&mut acc, b);
                        assert_eq!(acc, want);
                    }
                }
            }
        };
    }
    check!(bytes_match_the_definition, Map8, u8, 8);
    check!(words_match_the_definition, Map16, u16, 16);
}
