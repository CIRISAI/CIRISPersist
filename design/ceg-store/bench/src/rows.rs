//! Made-up statements with the shape of CEG rows: a composite signature (3,373 bytes) and a small payload,
//! one to three earlier rows named, five keys. Row `i` is a function of `i` alone, so every store gets the
//! same rows and a check can make them again.

pub type Id = [u8; 32];
pub type Key = [u8; 16];

pub struct Row {
    /// The row id. In CEG the hash of the signed content.
    pub id: Id,
    /// The statement id. In CEG the hash of the statement, signature included.
    pub stmt: Id,
    pub bytes: Vec<u8>,
    pub names: Vec<Id>,
    pub keys: Vec<Key>,
}

/// splitmix64
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn fill(&mut self, b: &mut [u8]) {
        for c in b.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
    }
    /// Below `n`, small numbers far more often: a few rooms and people make most of the rows.
    pub fn skewed(&mut self, n: u64) -> u64 {
        let u = (self.next() >> 11) as f64 / (1u64 << 53) as f64;
        ((n as f64).powf(u) - 1.0) as u64
    }
}

pub fn id_of(i: u64) -> Id {
    let mut b = [0; 32];
    Rng(i.wrapping_mul(0xD134_2543_DE82_EF95) ^ 0xA5A5).fill(&mut b);
    b
}

/// Key `v` of kind `tag`. In CEG the kernel says which keys a row carries.
pub fn key(tag: u64, v: u64) -> Key {
    let mut b = [0; 16];
    Rng(tag.wrapping_mul(0x123_4567) ^ v.wrapping_mul(0xD134_2543_DE82_EF95)).fill(&mut b);
    b
}

/// The kind of the key that stands for a row's room.
pub const ROOM: u64 = 5;
pub const ROOMS: u64 = 120;

/// The text the erasure checks look for in the files.
pub fn mark(i: u64) -> String {
    format!("MARK-{i:012}-SECRET")
}

pub fn row(i: u64) -> Row {
    let mut r = Rng(i ^ 0x00C0_FFEE_00C0_FFEE);
    let mut stmt = [0; 32];
    r.fill(&mut stmt);
    let mut names = vec![];
    if i > 0 {
        for _ in 0..1 + r.next() % 3 {
            // mostly recent rows, some roster heads, some old ones
            let j = match r.next() % 10 {
                0..=5 => i - 1 - r.next() % 50.min(i),
                6..=7 => (i - 1) / 500 * 500,
                _ => r.next() % i,
            };
            if !names.contains(&id_of(j)) {
                names.push(id_of(j));
            }
        }
    }
    let (family, signer, subject, room) = (r.skewed(60), r.skewed(300), r.skewed(800), r.skewed(ROOMS));
    let keys = vec![key(1, family), key(2, signer), key(3, subject), key(4, room << 8 | family), key(ROOM, room)];
    let mut bytes = vec![0; 3373 + 500 + (r.next() % 1400) as usize];
    r.fill(&mut bytes);
    let m = mark(i);
    bytes[3400..3400 + m.len()].copy_from_slice(m.as_bytes());
    Row { id: id_of(i), stmt, bytes, names, keys }
}
