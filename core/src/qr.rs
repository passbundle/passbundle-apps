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

    fn read(rows: &Square) -> Vec<u8> {
        read_at(rows).1
    }

    /// What a square says, read back as a reader would, with the level its
    /// format information names.
    fn read_at(rows: &Square) -> (Level, Vec<u8>) {
        let n = rows.len();
        let version = (n - 17) / 4;
        let mut format = 0;
        for i in 0..15 {
            let bit = if i < 8 {
                rows[8][n - 1 - i]
            } else {
                rows[n - 15 + i][8]
            };
            format |= usize::from(bit) << i;
        }
        // The level and mask whose format word this is.
        let (level, mask) = [Level::L, Level::M, Level::Q, Level::H]
            .into_iter()
            .flat_map(|level| (0..8).map(move |mask| (level, mask)))
            .find(|&(level, mask)| bch(level.bits() << 3 | mask, 10, 0x537) ^ 0x5412 == format)
            .unwrap();
        if version >= 7 {
            let word = (0..18)
                .map(|i| usize::from(rows[i / 3][n - 11 + i % 3]) << i)
                .sum::<usize>();
            assert_eq!(word, [0x07c94, 0x085bc, 0x09a99, 0x0a4d3][version - 7]);
        }
        let mut bits = Vec::new();
        let reserved = patterns(version);
        let columns: Vec<_> = (0..n).rev().filter(|&x| x != 6).collect();
        for (stripe, pair) in columns.as_chunks::<2>().0.iter().enumerate() {
            for i in 0..n {
                let y = if stripe % 2 == 1 { i } else { n - i - 1 };
                for &x in pair {
                    if reserved[y][x] == FREE {
                        bits.push(rows[y][x] ^ u8::from(masked(mask, x, y)));
                    }
                }
            }
        }
        let (size, count, ecc) = level.table()[version - 1];
        let mut bytes = bits
            .as_chunks::<8>()
            .0
            .iter()
            .map(|b| b.iter().fold(0u8, |a, &v| a * 2 + v));
        let mut blocks = vec![vec![]; count];
        for i in 0..size {
            let b = if i < size - size % count {
                i % count
            } else {
                count - (size - i)
            };
            blocks[b].push(bytes.next().unwrap());
        }
        let mut data = Vec::new();
        for block in &blocks {
            data.extend_from_slice(block);
        }
        for _ in 0..ecc {
            for block in &mut blocks {
                block.push(bytes.next().unwrap());
            }
        }
        assert!(bytes.next().is_none());
        for block in blocks {
            let (part, check) = block.split_at(block.len() - ecc);
            assert_eq!(check, &correction(part, ecc)[..]);
            // A valid polynomial vanishes at every generator root.
            let mut root = 1;
            for _ in 0..ecc {
                assert_eq!(block.iter().fold(0, |a, &b| multiply(a, root) ^ b), 0);
                root = multiply(root, 2);
            }
        }
        assert_eq!(data[0] >> 4, 4);
        let offset = if version < 10 { 1 } else { 2 };
        // The count's bits, 8 before version 10 and 16 from it, after the
        // mode's four.
        let len = data[..=offset]
            .iter()
            .fold(0usize, |count, &byte| count << 8 | usize::from(byte))
            >> 4
            & if version < 10 { 0xff } else { 0xffff };
        let text = data[offset..]
            .windows(2)
            .take(len)
            .map(|w| (w[0] << 4) | (w[1] >> 4))
            .collect();
        (level, text)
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
