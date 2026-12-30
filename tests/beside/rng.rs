//! The one source of chance: `splitmix64` over the seed.

/// This seed moved by the variable `SHIFT`, for the runs on sound code under 0 to
/// 15; with 0 or without it, the seed itself. What kind of world it is goes by
/// remainders of the seed (10, 12, 16, 100), and those stay as they are.
pub fn moved(seed: u64) -> u64 {
    let by = std::env::var("SHIFT").map_or(0, |n| n.parse().expect("SHIFT is a number"));
    seed + 1_200_000 * by
}

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x6A09_E667_F3BC_C908)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `n` (`n` is not 0).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn usize(&mut self, n: usize) -> usize {
        usize::try_from(self.below(n as u64)).expect("fits")
    }

    /// True `percent` times in a hundred.
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn of<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.usize(v.len())]
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 8);
        while out.len() < n {
            out.extend_from_slice(&self.next().to_le_bytes());
        }
        out.truncate(n);
        out
    }

    pub fn array(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().expect("32 bytes")
    }

    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.usize(i + 1);
            v.swap(i, j);
        }
    }
}
