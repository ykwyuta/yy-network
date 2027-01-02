//! The two matches that carry a little program: `u32` and `bpf`.

use super::parse::{num, Result};

fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i.checked_add(4)?)?.try_into().ok()?))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    And,
    Left,
    Right,
    At,
}

/// Location (start, operations) and the accepted ranges.
type Test = (u32, Vec<(Op, u32)>, Vec<(u32, u32)>);

/// `--u32 "6&0xFF=17 && 4&0x3FFF=0"`
#[derive(Clone, Debug, PartialEq)]
pub struct U32 {
    pub text: String,
    tests: Vec<Test>,
}

impl U32 {
    pub(super) fn parse(text: &str) -> Result<U32> {
        let n = |s: &str| num::<u32>(s.trim(), "--u32");
        let mut tests = Vec::new();
        for t in text.split("&&") {
            let (loc, vals) = t.split_once('=').ok_or_else(|| format!("u32: 「=」がありません: {}", t.trim()))?;
            let mut ops = Vec::new();
            let mut rest = loc;
            let cut = |s: &str| s.find(['&', '<', '>', '@']).unwrap_or(s.len());
            let start = n(&rest[..cut(rest)])?;
            rest = &rest[cut(rest)..];
            while !rest.is_empty() {
                let (op, len) = match rest {
                    r if r.starts_with('&') => (Op::And, 1),
                    r if r.starts_with("<<") => (Op::Left, 2),
                    r if r.starts_with(">>") => (Op::Right, 2),
                    r if r.starts_with('@') => (Op::At, 1),
                    _ => return Err(format!("u32: 不正な演算子: {rest}")),
                };
                rest = &rest[len..];
                ops.push((op, n(&rest[..cut(rest)])?));
                rest = &rest[cut(rest)..];
            }
            let vals = vals
                .split(',')
                .map(|v| match v.split_once(':') {
                    Some((a, b)) => Ok((n(a)?, n(b)?)),
                    None => n(v).map(|x| (x, x)),
                })
                .collect::<Result<Vec<_>>>()?;
            if ops.len() > 10 || vals.len() > 10 {
                return Err("u32: 1つのテストは演算子も値も 10 個までです".into());
            }
            tests.push((start, ops, vals));
        }
        if tests.len() > 10 {
            return Err("u32: at most 10 tests".into());
        }
        Ok(U32 { text: text.into(), tests })
    }

    pub(super) fn eval(&self, b: &[u8]) -> bool {
        let value = |start: u32, ops: &[(Op, u32)]| {
            let mut at = 0usize;
            let mut v = be32(b, start as usize)?;
            for &(op, n) in ops {
                match op {
                    Op::And => v &= n,
                    Op::Left => v = v.checked_shl(n).unwrap_or(0),
                    Op::Right => v = v.checked_shr(n).unwrap_or(0),
                    Op::At => {
                        at = at.checked_add(v as usize)?;
                        v = be32(b, at.checked_add(n as usize)?)?;
                    }
                }
            }
            Some(v)
        };
        self.tests.iter().all(|(s, ops, vals)| value(*s, ops).is_some_and(|v| vals.iter().any(|r| r.0 <= v && v <= r.1)))
    }
}

/// `--bytecode "4,48 0 0 9,21 0 1 6,6 0 0 1,6 0 0 0"`: classic BPF.
#[derive(Clone, Debug, PartialEq)]
pub struct Bpf {
    pub text: String,
    code: Vec<(u16, u8, u8, u32)>,
}

impl Bpf {
    pub(super) fn parse(text: &str) -> Result<Bpf> {
        let mut parts = text.trim().trim_end_matches(',').split(',');
        let n: usize = num::<u16>(parts.next().unwrap_or("").trim(), "bpf: 命令数")?.into();
        let mut code: Vec<(u16, u8, u8, u32)> = Vec::new();
        for p in parts {
            let w: Vec<&str> = p.split_whitespace().collect();
            let [c, t, f, k] = w[..] else { return Err(format!("bpf: 命令は「code jt jf k」の4つの数です: {p}")) };
            code.push((num(c, "code")?, num(t, "jt")?, num(f, "jf")?, num(k, "k")?));
        }
        if code.len() != n || n == 0 || n > 64 {
            return Err(format!("bpf: 命令数 {n} と実際の数 {} が合いません (最大64)", code.len()));
        }
        // the kernel's checker: jumps stay inside, the program ends
        for (i, &(c, t, f, k)) in code.iter().enumerate() {
            let far = match c {
                0x05 => k as usize,
                c if c & 7 == 5 => t.max(f).into(),
                _ => 0,
            };
            if (c & 7 == 5 && far.saturating_add(i + 1) >= n) || (matches!(c & 7, 2 | 3) && k > 15) {
                return Err(format!("bpf: 命令 {i} の飛び先かメモリ番号が範囲外です"));
            }
        }
        if code[n - 1].0 & 7 != 6 {
            return Err("bpf: 最後の命令は RET でなければなりません".into());
        }
        Ok(Bpf { text: text.into(), code })
    }

    pub(super) fn eval(&self, b: &[u8]) -> bool {
        self.run(b).unwrap_or(0) != 0
    }

    /// None: a load outside the packet or an unknown instruction.
    fn run(&self, b: &[u8]) -> Option<u32> {
        let (mut a, mut x, mut mem, mut pc) = (0u32, 0u32, [0u32; 16], 0usize);
        loop {
            let &(c, t, f, k) = self.code.get(pc)?;
            pc += 1;
            let load = |i: usize| {
                Some(match c & 0x18 {
                    0x00 => be32(b, i)?,
                    0x08 => u16::from_be_bytes(b.get(i..i.checked_add(2)?)?.try_into().ok()?).into(),
                    _ => (*b.get(i)?).into(),
                })
            };
            let src = if c & 8 != 0 { x } else { k };
            match (c & 7, c & 0xe0) {
                (0 | 1, mode) => {
                    let v = match mode {
                        0x00 => k,
                        0x20 => load(k as usize)?,
                        0x40 => load((x as usize).checked_add(k as usize)?)?,
                        0x60 => *mem.get(k as usize)?,
                        0x80 => b.len() as u32,
                        0xa0 => u32::from(*b.get(k as usize)? & 15) * 4,
                        _ => return None,
                    };
                    if c & 7 == 0 { a = v } else { x = v }
                }
                (2, _) => *mem.get_mut(k as usize)? = a,
                (3, _) => *mem.get_mut(k as usize)? = x,
                (4, _) => {
                    a = match c & 0xf0 {
                        0x00 => a.wrapping_add(src),
                        0x10 => a.wrapping_sub(src),
                        0x20 => a.wrapping_mul(src),
                        0x30 => a.checked_div(src)?,
                        0x40 => a | src,
                        0x50 => a & src,
                        0x60 => a.checked_shl(src).unwrap_or(0),
                        0x70 => a.checked_shr(src).unwrap_or(0),
                        0x80 => a.wrapping_neg(),
                        0x90 => a.checked_rem(src)?,
                        0xa0 => a ^ src,
                        _ => return None,
                    }
                }
                (5, _) => {
                    let hit = match c & 0xf0 {
                        0x00 => {
                            pc = pc.checked_add(k as usize)?;
                            continue;
                        }
                        0x10 => a == src,
                        0x20 => a > src,
                        0x30 => a >= src,
                        0x40 => a & src != 0,
                        _ => return None,
                    };
                    pc += usize::from(if hit { t } else { f });
                }
                (6, _) => return Some(if c & 0x18 == 0x10 { a } else { k }),
                _ => {
                    if c & 0x80 != 0 { a = x } else { x = a }
                }
            }
        }
    }
}
