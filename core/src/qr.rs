//! A QR code for the authenticator app's link at sign-up (DESIGN.md in the
//! meta repo, "Two-step login at sign-up (D47.2)", "In our apps (R7)"), so a
//! phone's camera can take the key from a computer's screen. The app has no
//! QR package and takes no new one, so this is ISO/IEC 18004 written out:
//! byte mode, versions 1 to 10 (up to 271 bytes at level L, 213 at M), every
//! error correction level (the app uses M, `encode`; the others are there so
//! the encoder is checked at each), the eight masks with the standard's
//! penalty rules, and the format and version information. The screen draws
//! the square it returns with a quiet zone of four modules around it.

use crate::{Error, Result};
use zeroize::Zeroizing;

/// How much of a code is for correcting errors: about 7% (L), 15% (M),
/// 25% (Q), or 30% (H) of it can be read wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    L,
    M,
    Q,
    H,
}

impl Level {
    /// The level's two bits in the format information.
    fn bits(self) -> usize {
        match self {
            Level::L => 1,
            Level::M => 0,
            Level::Q => 3,
            Level::H => 2,
        }
    }

    /// Its data codewords, blocks, and correction codewords per block, for
    /// versions 1 to 10 (the standard's table 9).
    fn table(self) -> &'static [(usize, usize, usize); 10] {
        match self {
            Level::L => &L,
            Level::M => &M,
            Level::Q => &Q,
            Level::H => &H,
        }
    }
}

const L: [(usize, usize, usize); 10] = [
    (19, 1, 7),
    (34, 1, 10),
    (55, 1, 15),
    (80, 1, 20),
    (108, 1, 26),
    (136, 2, 18),
    (156, 2, 20),
    (194, 2, 24),
    (232, 2, 30),
    (274, 4, 18),
];

const Q: [(usize, usize, usize); 10] = [
    (13, 1, 13),
    (22, 1, 22),
    (34, 2, 18),
    (48, 2, 26),
    (62, 4, 18),
    (76, 4, 24),
    (88, 6, 18),
    (110, 6, 22),
    (132, 8, 20),
    (154, 8, 24),
];

const H: [(usize, usize, usize); 10] = [
    (9, 1, 17),
    (16, 1, 28),
    (26, 2, 22),
    (36, 4, 16),
    (46, 4, 22),
    (60, 4, 28),
    (66, 5, 26),
    (86, 6, 26),
    (100, 8, 24),
    (122, 8, 28),
];

const M: [(usize, usize, usize); 10] = [
    (16, 1, 10),
    (28, 1, 16),
    (44, 1, 26),
    (64, 2, 18),
    (86, 2, 24),
    (108, 4, 16),
    (124, 4, 18),
    (154, 4, 22),
    (182, 5, 22),
    (216, 5, 26),
];

fn multiply(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        b >>= 1;
        a = (a << 1) ^ if a & 128 != 0 { 0x1d } else { 0 };
    }
    product
}

// Coefficients in descending order. Divide by the product of x + alpha^i
// for i from 0 through degree - 1, keeping just the remainder.
fn correction(data: &[u8], degree: usize) -> Zeroizing<Vec<u8>> {
    let mut generator = vec![1];
    let mut root = 1;
    for _ in 0..degree {
        generator.push(0);
        for i in (1..generator.len()).rev() {
            generator[i] ^= multiply(generator[i - 1], root);
        }
        root = multiply(root, 2);
    }
    let mut rem = Zeroizing::new(vec![0; degree]);
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.rotate_left(1);
        rem[degree - 1] = 0;
        for (r, g) in rem.iter_mut().zip(&generator[1..]) {
            *r ^= multiply(*g, factor);
        }
    }
    rem
}

fn codewords(text: &str, version: usize, level: Level) -> Zeroizing<Vec<u8>> {
    let (capacity, count, degree) = level.table()[version - 1];
    // The four-bit mode and four terminating zeros align the stream.
    let mut data = Zeroizing::new(Vec::with_capacity(capacity));
    let len = text.len();
    if version == 10 {
        data.push(0x40);
    }
    data.push((if version == 10 { 0 } else { 0x40 }) | (len >> 4) as u8);
    let mut carry = (len as u8) << 4;
    for byte in text.bytes() {
        data.push(carry | (byte >> 4));
        carry = byte << 4;
    }
    data.push(carry);
    for i in 0..capacity - data.len() {
        data.push([0xec, 0x11][i % 2]);
    }

    let mut blocks = Vec::new();
    let mut start = 0;
    for b in 0..count {
        let size = capacity / count + usize::from(b >= count - capacity % count);
        let block = &data[start..start + size];
        blocks.push((block, correction(block, degree)));
        start += size;
    }
    let mut stream = Zeroizing::new(Vec::with_capacity(capacity + count * degree));
    for i in 0..=capacity / count {
        for (block, _) in &blocks {
            if let Some(byte) = block.get(i) {
                stream.push(*byte);
            }
        }
    }
    for i in 0..degree {
        for (_, ecc) in &blocks {
            stream.push(ecc[i]);
        }
    }
    stream
}

fn masked(mask: usize, x: usize, y: usize) -> bool {
    let product = x * y;
    match mask {
        0 => (x + y).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (x + y).is_multiple_of(3),
        4 => (y / 2 + x / 3).is_multiple_of(2),
        5 => product % 2 + product % 3 == 0,
        6 => (product % 2 + product % 3).is_multiple_of(2),
        _ => ((x + y) % 2 + product % 3).is_multiple_of(2),
    }
}

fn bch(data: usize, degree: usize, divisor: usize) -> usize {
    let mut remainder = data << degree;
    for shift in (0..6).rev() {
        if remainder & (1 << (shift + degree)) != 0 {
            remainder ^= divisor << shift;
        }
    }
    data << degree | remainder
}

type Square = Vec<Vec<u8>>;
const FREE: u8 = 2;

fn format_info(rows: &mut Square, level: Level, mask: usize) {
    let size = rows.len();
    let bits = bch(level.bits() << 3 | mask, 10, 0x537) ^ 0x5412;
    for i in 0..15 {
        let bit = ((bits >> i) & 1) as u8;
        match i {
            0..=5 => rows[i][8] = bit,
            6..=7 => rows[i + 1][8] = bit,
            8 => rows[8][7] = bit,
            _ => rows[8][14 - i] = bit,
        }
        if i < 8 {
            rows[8][size - 1 - i] = bit;
        } else {
            rows[size - 15 + i][8] = bit;
        }
    }
    rows[size - 8][8] = 1;
}

fn patterns(version: usize) -> Square {
    let n = 17 + 4 * version;
    let mut rows = vec![vec![FREE; n]; n];
    for (i, row) in rows.iter_mut().enumerate() {
        row[6] = 1 - (i % 2) as u8;
    }
    for (i, bit) in rows[6].iter_mut().enumerate() {
        *bit = 1 - (i % 2) as u8;
    }
    for (cx, cy) in [(3, 3), (n - 4, 3), (3, n - 4)] {
        for (y, row) in rows.iter_mut().enumerate() {
            for (x, v) in row.iter_mut().enumerate() {
                let d = x.abs_diff(cx).max(y.abs_diff(cy));
                if d <= 4 {
                    *v = u8::from(d != 2 && d != 4);
                }
            }
        }
    }
    let centers = match version {
        1 => vec![],
        2..=6 => vec![6, n - 7],
        _ => vec![6, n / 2, n - 7],
    };
    for &cy in &centers {
        for &cx in &centers {
            if (cx == 6 && (cy == 6 || cy == n - 7)) || (cy == 6 && cx == n - 7) {
                continue;
            }
            for dy in 0usize..5 {
                for dx in 0usize..5 {
                    rows[cy + dy - 2][cx + dx - 2] =
                        u8::from(dx.abs_diff(2).max(dy.abs_diff(2)) != 1);
                }
            }
        }
    }
    if version >= 7 {
        let bits = bch(version, 12, 0x1f25);
        for i in 0..18 {
            let (x, y) = (n - 11 + i % 3, i / 3);
            rows[y][x] = ((bits >> i) & 1) as u8;
            rows[x][y] = rows[y][x];
        }
    }
    // Reserved here; each mask's drawing writes its own.
    format_info(&mut rows, Level::M, 0);
    rows
}

fn draw(base: &Square, stream: &[u8], level: Level, mask: usize) -> Square {
    let mut rows = base.clone();
    let n = rows.len();
    format_info(&mut rows, level, mask);
    let mut right = n - 1;
    let mut up = true;
    let mut i = 0;
    while right > 0 {
        if right == 6 {
            right = 5;
        }
        for line in 0..n {
            let y = if up { n - 1 - line } else { line };
            for x in [right, right - 1] {
                if rows[y][x] != FREE {
                    continue;
                }
                let byte = stream.get(i / 8).copied().unwrap_or(0);
                rows[y][x] = ((byte >> (7 - i % 8)) & 1) ^ u8::from(masked(mask, x, y));
                i += 1;
            }
        }
        up = !up;
        right = right.saturating_sub(2);
    }
    debug_assert!((0..8).contains(&(i - stream.len() * 8)));
    rows
}

fn line_penalty(line: impl Iterator<Item = u8>, n: usize) -> usize {
    // Include the white border for finder ratios, but not for runs.
    let mut runs = vec![0usize];
    for bit in line {
        if runs.len() % 2 == bit as usize {
            runs.push(0);
        }
        *runs.last_mut().unwrap() += 1;
    }
    let mut score = runs
        .iter()
        .map(|&r| if r >= 5 { r - 2 } else { 0 })
        .sum::<usize>();
    if runs.len().is_multiple_of(2) {
        runs.push(0);
    }
    runs[0] += n;
    *runs.last_mut().unwrap() += n;
    for w in runs.windows(7).step_by(2) {
        let unit = w[1];
        if w[2..6] == [unit, 3 * unit, unit, unit] {
            if w[0] >= 4 * unit && w[6] >= unit {
                score += 40;
            }
            if w[6] >= 4 * unit && w[0] >= unit {
                score += 40;
            }
        }
    }
    score
}

fn penalty(rows: &Square) -> usize {
    let n = rows.len();
    let mut score = 0;
    for (x, row) in rows.iter().enumerate() {
        score += line_penalty(row.iter().copied(), n);
        score += line_penalty(rows.iter().map(|r| r[x]), n);
    }
    for pair in rows.windows(2) {
        for (a, b) in pair[0].windows(2).zip(pair[1].windows(2)) {
            if a == b && a[0] == a[1] {
                score += 3;
            }
        }
    }
    let dark = rows.iter().flatten().filter(|&&v| v == 1).count();
    score + 10 * ((20 * dark).abs_diff(10 * n * n) / (n * n))
}

/// The link's QR code at level M, as rows of modules (1 is dark), with no
/// quiet zone: the smallest version it fits, and of the eight masks the one
/// the standard's penalty rules score lowest.
pub fn encode(text: &str) -> Result<Vec<Vec<u8>>> {
    encode_at(text, Level::M)
}

/// `encode` at a given level.
pub fn encode_at(text: &str, level: Level) -> Result<Vec<Vec<u8>>> {
    let version = level
        .table()
        .iter()
        .enumerate()
        .position(|(i, &(capacity, _, _))| text.len() <= capacity - if i == 9 { 3 } else { 2 })
        .ok_or_else(|| {
            Error::Recovery("That's too long for this QR code. Type the key instead.".into())
        })?
        + 1;
    let stream = codewords(text, version, level);
    let base = patterns(version);
    (0..8)
        .map(|mask| draw(&base, &stream, level, mask))
        .min_by_key(penalty)
        .ok_or(Error::Canceled)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A reader of its own, written again from ISO/IEC 18004 apart from the
    // encoder (the review, RA-R8): its own tables, its own field
    // arithmetic, its own masks, and its own map of where the function
    // patterns are, so a mistake in the encoder's can't pass by being made
    // twice. It calls nothing above. The outside check is Apple's Core
    // Image, which read every level and version the encoder makes
    // (DESIGN.md in the meta repo, "Settled in our apps").

    /// The format information's 15 bits after masking, for each level and
    /// mask 0 to 7 (Annex C, table C.1).
    const FORMAT: [(Level, [usize; 8]); 4] = [
        (
            Level::L,
            [
                0x77c4, 0x72f3, 0x7daa, 0x789d, 0x662f, 0x6318, 0x6c41, 0x6976,
            ],
        ),
        (
            Level::M,
            [
                0x5412, 0x5125, 0x5e7c, 0x5b4b, 0x45f9, 0x40ce, 0x4f97, 0x4aa0,
            ],
        ),
        (
            Level::Q,
            [
                0x355f, 0x3068, 0x3f31, 0x3a06, 0x24b4, 0x2183, 0x2eda, 0x2bed,
            ],
        ),
        (
            Level::H,
            [
                0x1689, 0x13be, 0x1ce7, 0x19d0, 0x0762, 0x0255, 0x0d0c, 0x083b,
            ],
        ),
    ];

    /// The version information, versions 7 to 10 (Annex D, table D.1).
    const VERSION_INFO: [usize; 4] = [0x07c94, 0x085bc, 0x09a99, 0x0a4d3];

    /// The alignment patterns' row and column centers, versions 1 to 10
    /// (Annex E, table E.1).
    const ALIGNMENT: [&[usize]; 10] = [
        &[],
        &[6, 18],
        &[6, 22],
        &[6, 26],
        &[6, 30],
        &[6, 34],
        &[6, 22, 38],
        &[6, 24, 42],
        &[6, 26, 46],
        &[6, 28, 50],
    ];

    /// Codewords in all, and the remainder bits after them, versions 1 to
    /// 10 (table 1).
    const CODEWORDS: [usize; 10] = [26, 44, 70, 100, 134, 172, 196, 242, 292, 346];
    const REMAINDER: [usize; 10] = [0, 7, 7, 7, 7, 7, 0, 0, 0, 0];

    /// Table 9, versions 1 to 10: each level's correction codewords per
    /// block, and its blocks as (how many, data codewords in each).
    fn blocks(version: usize, level: Level) -> (usize, &'static [(usize, usize)]) {
        const L9: [(usize, &[(usize, usize)]); 10] = [
            (7, &[(1, 19)]),
            (10, &[(1, 34)]),
            (15, &[(1, 55)]),
            (20, &[(1, 80)]),
            (26, &[(1, 108)]),
            (18, &[(2, 68)]),
            (20, &[(2, 78)]),
            (24, &[(2, 97)]),
            (30, &[(2, 116)]),
            (18, &[(2, 68), (2, 69)]),
        ];
        const M9: [(usize, &[(usize, usize)]); 10] = [
            (10, &[(1, 16)]),
            (16, &[(1, 28)]),
            (26, &[(1, 44)]),
            (18, &[(2, 32)]),
            (24, &[(2, 43)]),
            (16, &[(4, 27)]),
            (18, &[(4, 31)]),
            (22, &[(2, 38), (2, 39)]),
            (22, &[(3, 36), (2, 37)]),
            (26, &[(4, 43), (1, 44)]),
        ];
        const Q9: [(usize, &[(usize, usize)]); 10] = [
            (13, &[(1, 13)]),
            (22, &[(1, 22)]),
            (18, &[(2, 17)]),
            (26, &[(2, 24)]),
            (18, &[(2, 15), (2, 16)]),
            (24, &[(4, 19)]),
            (18, &[(2, 14), (4, 15)]),
            (22, &[(4, 18), (2, 19)]),
            (20, &[(4, 16), (4, 17)]),
            (24, &[(6, 19), (2, 20)]),
        ];
        const H9: [(usize, &[(usize, usize)]); 10] = [
            (17, &[(1, 9)]),
            (28, &[(1, 16)]),
            (22, &[(2, 13)]),
            (16, &[(4, 9)]),
            (22, &[(2, 11), (2, 12)]),
            (28, &[(4, 15)]),
            (26, &[(4, 13), (1, 14)]),
            (26, &[(4, 14), (2, 15)]),
            (24, &[(4, 12), (4, 13)]),
            (28, &[(6, 15), (2, 16)]),
        ];
        match level {
            Level::L => L9[version - 1],
            Level::M => M9[version - 1],
            Level::Q => Q9[version - 1],
            Level::H => H9[version - 1],
        }
    }

    /// Whether mask `mask` flips the module at row `i`, column `j` (table
    /// 10, in its own i and j).
    fn flips(mask: usize, i: usize, j: usize) -> bool {
        match mask {
            0 => (i + j).is_multiple_of(2),
            1 => i.is_multiple_of(2),
            2 => j.is_multiple_of(3),
            3 => (i + j).is_multiple_of(3),
            4 => (i / 2 + j / 3).is_multiple_of(2),
            5 => (i * j) % 2 + (i * j) % 3 == 0,
            6 => ((i * j) % 2 + (i * j) % 3).is_multiple_of(2),
            7 => ((i + j) % 2 + (i * j) % 3).is_multiple_of(2),
            _ => unreachable!(),
        }
    }

    /// Whether the module at row `i`, column `j` of a version's symbol is a
    /// function pattern's or the format or version information's, not data.
    fn function_module(version: usize, i: usize, j: usize) -> bool {
        let n = 17 + 4 * version;
        // Each finder with its separator, and the format information beside
        // it (with the dark module).
        let finders = (i < 9 && j < 9) || (i < 9 && j >= n - 8) || (i >= n - 8 && j < 9);
        let timing = i == 6 || j == 6;
        let last = n - 7;
        let alignment = ALIGNMENT[version - 1].iter().any(|&ci| {
            ALIGNMENT[version - 1].iter().any(|&cj| {
                let on_a_finder =
                    (ci == 6 && cj == 6) || (ci == 6 && cj == last) || (ci == last && cj == 6);
                !on_a_finder && i.abs_diff(ci) <= 2 && j.abs_diff(cj) <= 2
            })
        });
        let version_info = version >= 7
            && ((i < 6 && (n - 11..n - 8).contains(&j)) || (j < 6 && (n - 11..n - 8).contains(&i)));
        finders || timing || alignment || version_info
    }

    /// GF(256) with the standard's 0x11d, as tables of powers and logs.
    struct Field {
        exp: [u8; 512],
        log: [usize; 256],
    }

    impl Field {
        fn new() -> Field {
            let mut field = Field {
                exp: [0; 512],
                log: [0; 256],
            };
            let mut x: usize = 1;
            for power in 0..255 {
                field.exp[power] = x as u8;
                field.log[x] = power;
                x <<= 1;
                if x & 0x100 != 0 {
                    x ^= 0x11d;
                }
            }
            for power in 255..512 {
                field.exp[power] = field.exp[power - 255];
            }
            field
        }

        fn times(&self, a: u8, b: u8) -> u8 {
            if a == 0 || b == 0 {
                0
            } else {
                self.exp[self.log[a as usize] + self.log[b as usize]]
            }
        }

        /// A block is a codeword when it vanishes at each of the generator's
        /// roots, alpha to the 0 through `ecc - 1`.
        fn vanishes(&self, block: &[u8], ecc: usize) -> bool {
            (0..ecc).all(|k| {
                let root = self.exp[k];
                block.iter().fold(0, |sum, &c| self.times(sum, root) ^ c) == 0
            })
        }
    }

    /// Bits read in order from bytes.
    struct Bits<'a> {
        bytes: &'a [u8],
        at: usize,
    }

    impl Bits<'_> {
        fn left(&self) -> usize {
            self.bytes.len() * 8 - self.at
        }

        fn take(&mut self, count: usize) -> usize {
            assert!(count <= self.left(), "past the data");
            let mut value = 0;
            for _ in 0..count {
                let bit = (self.bytes[self.at / 8] >> (7 - self.at % 8)) & 1;
                value = value << 1 | usize::from(bit);
                self.at += 1;
            }
            value
        }
    }

    fn read(rows: &Square) -> Vec<u8> {
        read_at(rows).1
    }

    /// What a square says, read back as a reader would, with the level its
    /// format information names; every function pattern, the format and
    /// version information, the codewords' correction, and the padding
    /// checked on the way.
    fn read_at(rows: &Square) -> (Level, Vec<u8>) {
        let n = rows.len();
        assert!(rows.iter().all(|row| row.len() == n), "square");
        assert!(rows.iter().flatten().all(|&m| m <= 1), "modules only");
        assert!(
            n >= 21 && (n - 17).is_multiple_of(4),
            "a version's size: {n}"
        );
        let version = (n - 17) / 4;
        assert!(version <= 10);
        let dark = |i: usize, j: usize| rows[i][j] == 1;

        // The finders, their separators, the timing, the alignment
        // patterns, and the dark module.
        for (top, left) in [(0, 0), (0, n - 7), (n - 7, 0)] {
            for di in 0..7 {
                for dj in 0..7 {
                    let ring = di.min(dj).min(6 - di).min(6 - dj);
                    assert_eq!(
                        dark(top + di, left + dj),
                        ring != 1,
                        "finder at ({top}, {left})"
                    );
                }
            }
        }
        for k in 0..8 {
            for (i, j) in [
                (7, k),
                (k, 7),
                (7, n - 1 - k),
                (k, n - 8),
                (n - 8, k),
                (n - 1 - k, 7),
            ] {
                assert!(!dark(i, j), "separator at ({i}, {j})");
            }
        }
        for k in 8..n - 8 {
            assert_eq!(
                dark(6, k),
                k.is_multiple_of(2),
                "timing at row 6, column {k}"
            );
            assert_eq!(
                dark(k, 6),
                k.is_multiple_of(2),
                "timing at row {k}, column 6"
            );
        }
        let centers = ALIGNMENT[version - 1];
        for &ci in centers {
            for &cj in centers {
                if (ci == 6 && cj == 6) || (ci == 6 && cj == n - 7) || (ci == n - 7 && cj == 6) {
                    continue;
                }
                for di in 0..5 {
                    for dj in 0..5 {
                        let ring = di.min(dj).min(4 - di).min(4 - dj);
                        assert_eq!(
                            dark(ci + di - 2, cj + dj - 2),
                            ring != 1,
                            "alignment at ({ci}, {cj})"
                        );
                    }
                }
            }
        }
        assert!(dark(n - 8, 8), "the dark module");

        // The format information, both copies.
        let mut first = 0;
        let mut second = 0;
        for bit in 0..15 {
            let (i, j) = match bit {
                0..=5 => (bit, 8),
                6 => (7, 8),
                7 => (8, 8),
                8 => (8, 7),
                _ => (8, 14 - bit),
            };
            first |= usize::from(dark(i, j)) << bit;
            let (i, j) = if bit < 8 {
                (8, n - 1 - bit)
            } else {
                (n - 15 + bit, 8)
            };
            second |= usize::from(dark(i, j)) << bit;
        }
        assert_eq!(first, second, "the format information's two copies");
        let (level, mask) = FORMAT
            .iter()
            .find_map(|(level, words)| {
                words
                    .iter()
                    .position(|&w| w == first)
                    .map(|mask| (*level, mask))
            })
            .expect("a format word");

        // The version information, both copies.
        if version >= 7 {
            let mut corner = 0;
            let mut side = 0;
            for bit in 0..18 {
                corner |= usize::from(dark(bit / 3, n - 11 + bit % 3)) << bit;
                side |= usize::from(dark(n - 11 + bit % 3, bit / 3)) << bit;
            }
            assert_eq!(corner, VERSION_INFO[version - 7]);
            assert_eq!(side, VERSION_INFO[version - 7]);
        }

        // The data modules, two columns at a time from the right, up then
        // down, past the timing column, unmasked.
        let mut bits = Vec::new();
        let mut right = n - 1;
        let mut upward = true;
        loop {
            for step in 0..n {
                let i = if upward { n - 1 - step } else { step };
                for j in [right, right - 1] {
                    if !function_module(version, i, j) {
                        bits.push(u8::from(dark(i, j) != flips(mask, i, j)));
                    }
                }
            }
            upward = !upward;
            if right < 3 {
                break;
            }
            right -= 2;
            if right == 6 {
                right = 5;
            }
        }
        let total = CODEWORDS[version - 1];
        assert_eq!(
            bits.len(),
            8 * total + REMAINDER[version - 1],
            "data modules"
        );
        assert!(bits[8 * total..].iter().all(|&b| b == 0), "remainder bits");
        let codewords: Vec<u8> = bits[..8 * total]
            .chunks(8)
            .map(|byte| byte.iter().fold(0, |b, &bit| b << 1 | bit))
            .collect();

        // The blocks, out of their interleaving, each a codeword.
        let (ecc, groups) = blocks(version, level);
        let sizes: Vec<usize> = groups
            .iter()
            .flat_map(|&(count, data)| std::iter::repeat_n(data, count))
            .collect();
        assert_eq!(
            sizes.iter().map(|d| d + ecc).sum::<usize>(),
            total,
            "table 9"
        );
        let mut blocks: Vec<Vec<u8>> = vec![Vec::new(); sizes.len()];
        let mut next = codewords.iter();
        for k in 0..*sizes.iter().max().unwrap() {
            for (b, &size) in sizes.iter().enumerate() {
                if k < size {
                    blocks[b].push(*next.next().unwrap());
                }
            }
        }
        for _ in 0..ecc {
            for block in &mut blocks {
                block.push(*next.next().unwrap());
            }
        }
        assert!(next.next().is_none());
        let field = Field::new();
        let mut data = Vec::new();
        for (block, &size) in blocks.iter().zip(&sizes) {
            assert!(field.vanishes(block, ecc), "a block's correction");
            data.extend_from_slice(&block[..size]);
        }

        // Byte mode, its count, the bytes, the terminator, and the padding.
        let mut stream = Bits {
            bytes: &data,
            at: 0,
        };
        assert_eq!(stream.take(4), 0b0100, "byte mode");
        let len = stream.take(if version < 10 { 8 } else { 16 });
        let text: Vec<u8> = (0..len).map(|_| stream.take(8) as u8).collect();
        let terminator = stream.left().min(4);
        assert_eq!(stream.take(terminator), 0, "the terminator");
        let to_byte = stream.left() % 8;
        assert_eq!(stream.take(to_byte), 0, "zeros to the byte");
        let mut pad = 0;
        while stream.left() > 0 {
            assert_eq!(stream.take(8), [0xec, 0x11][pad % 2], "a pad codeword");
            pad += 1;
        }
        (level, text)
    }

    #[test]
    fn the_readers_own_tables_hold_together() {
        for version in 1..=10 {
            let n = 17 + 4 * version;
            let data = (0..n)
                .flat_map(|i| (0..n).map(move |j| (i, j)))
                .filter(|&(i, j)| !function_module(version, i, j))
                .count();
            assert_eq!(data, 8 * CODEWORDS[version - 1] + REMAINDER[version - 1]);
            for level in [Level::L, Level::M, Level::Q, Level::H] {
                let (ecc, groups) = blocks(version, level);
                let total: usize = groups
                    .iter()
                    .map(|&(count, size)| count * (size + ecc))
                    .sum();
                assert_eq!(total, CODEWORDS[version - 1], "{level:?} {version}");
            }
        }
        // The format words are a BCH code: any two differ in at least 7
        // bits, so a reader tells each from the others.
        let words: Vec<usize> = FORMAT.iter().flat_map(|(_, w)| w.iter().copied()).collect();
        for (a, x) in words.iter().enumerate() {
            for y in &words[a + 1..] {
                assert!((x ^ y).count_ones() >= 7);
            }
        }
    }

    #[test]
    fn boundaries_and_patterns() {
        let mut first = 0;
        for (i, last) in [14, 26, 42, 62, 84, 106, 122, 152, 180, 213]
            .into_iter()
            .enumerate()
        {
            for len in [first, last] {
                let text = "a".repeat(len);
                let matrix = encode(&text).unwrap();
                let n = matrix.len();
                assert_eq!(n, 21 + 4 * i);
                assert_eq!(&matrix[0][..8], &[1, 1, 1, 1, 1, 1, 1, 0]);
                assert_eq!(&matrix[3][n - 7..], &[1, 0, 1, 1, 1, 0, 1]);
                assert_eq!(&matrix[n - 2][..7], &[1, 0, 0, 0, 0, 0, 1]);
                for (j, row) in matrix.iter().enumerate().take(n - 8).skip(8) {
                    assert_eq!(matrix[6][j], 1 - (j % 2) as u8);
                    assert_eq!(row[6], matrix[6][j]);
                }
                assert_eq!(read(&matrix), text.as_bytes());
            }
            first = last + 1;
        }
        assert!(encode(&"a".repeat(214)).is_err());
    }

    #[test]
    fn every_level_fits_up_to_its_capacity_and_reads_back_at_that_level() {
        for level in [Level::L, Level::M, Level::Q, Level::H] {
            let mut first = 0;
            for (i, &(capacity, _, _)) in level.table().iter().enumerate() {
                let last = capacity - if i == 9 { 3 } else { 2 };
                for len in [first, last] {
                    let text = "b".repeat(len);
                    let matrix = encode_at(&text, level).unwrap();
                    assert_eq!(matrix.len(), 21 + 4 * i, "{level:?} {len}");
                    assert_eq!(read_at(&matrix), (level, text.into_bytes()));
                }
                first = last + 1;
            }
            assert!(encode_at(&"b".repeat(first), level).is_err());
        }
    }

    const LINK: &str = "otpauth://totp/PassBundle:ana%40example.test\
        ?secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567&issuer=PassBundle";

    #[test]
    fn each_mask_and_the_best_one_read_back() {
        for text in ["Hello, \u{4e16}\u{754c}", LINK] {
            for level in [Level::L, Level::M, Level::Q, Level::H] {
                let best = encode_at(text, level).unwrap();
                let version = (best.len() - 17) / 4;
                for mask in 0..8 {
                    let square = draw(
                        &patterns(version),
                        &codewords(text, version, level),
                        level,
                        mask,
                    );
                    assert!(penalty(&best) <= penalty(&square));
                    assert_eq!(read_at(&square), (level, text.as_bytes().to_vec()));
                }
            }
        }
    }
}
