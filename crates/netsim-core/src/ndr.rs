//! Network Data Representation (C706 chapter 14): how remote procedure calls
//! write their parameters. Little endian, 32 bit pointers.

use crate::smb::ntlm::{narrow, wide};

type Later = Box<dyn FnOnce(&mut W)>;

/// Writes one value after the other; what a pointer leads to follows when
/// the value with the pointer is complete.
#[derive(Default)]
pub(crate) struct W {
    pub b: Vec<u8>,
    later: Vec<Later>,
    id: u32,
}

impl W {
    pub fn align(&mut self, n: usize) -> &mut W {
        self.b.resize(self.b.len().next_multiple_of(n), 0);
        self
    }
    pub fn raw(&mut self, v: &[u8]) -> &mut W {
        self.b.extend(v);
        self
    }
    pub fn u8(&mut self, v: u8) -> &mut W {
        self.raw(&[v])
    }
    pub fn u16(&mut self, v: u16) -> &mut W {
        self.align(2).raw(&v.to_le_bytes())
    }
    pub fn u32(&mut self, v: u32) -> &mut W {
        self.align(4).raw(&v.to_le_bytes())
    }
    /// A number of 8 bytes that is aligned.
    pub fn u64(&mut self, v: u64) -> &mut W {
        self.align(8).raw(&v.to_le_bytes())
    }
    /// A time: two numbers of 4 bytes.
    pub fn time(&mut self, v: u64) -> &mut W {
        self.align(4).raw(&v.to_le_bytes())
    }
    pub fn ptr(&mut self, to: impl FnOnce(&mut W) + 'static) -> &mut W {
        self.id += 4;
        let id = 0x2_0000 + self.id;
        self.u32(id);
        self.later.push(Box::new(to));
        self
    }
    pub fn null(&mut self) -> &mut W {
        self.u32(0)
    }
    /// The value is complete: write what its pointers lead to.
    pub fn end(&mut self) -> &mut W {
        for f in std::mem::take(&mut self.later) {
            f(self);
            self.end();
        }
        self
    }
    /// The body of a zero terminated string.
    pub fn str(&mut self, s: &str) -> &mut W {
        let b = wide(&format!("{s}\0"));
        let n = b.len() as u32 / 2;
        self.u32(n).u32(0).u32(n).raw(&b)
    }
    pub fn str_ptr(&mut self, s: &str) -> &mut W {
        let s = s.to_string();
        self.ptr(move |w| _ = w.str(&s))
    }
    /// RPC_UNICODE_STRING
    pub fn string(&mut self, s: &str) -> &mut W {
        self.counted(s, 0)
    }
    /// The same with room for a zero at the end.
    pub fn string_large(&mut self, s: &str) -> &mut W {
        self.counted(s, 2)
    }
    fn counted(&mut self, s: &str, more: u16) -> &mut W {
        let b = wide(s);
        let n = b.len() as u16;
        self.align(4);
        if n == 0 {
            return self.u16(0).u16(0).null();
        }
        self.u16(n).u16(n + more).ptr(move |w| _ = w.u32(u32::from(n + more) / 2).u32(0).u32(u32::from(n) / 2).raw(&b))
    }
    /// An array behind a pointer, after its length.
    pub fn list<T: 'static>(&mut self, v: Vec<T>, one: impl Fn(&mut W, &T) + 'static) -> &mut W {
        self.u32(v.len() as u32);
        self.items(v, one)
    }
    /// Only the array behind a pointer.
    pub fn items<T: 'static>(&mut self, v: Vec<T>, one: impl Fn(&mut W, &T) + 'static) -> &mut W {
        if v.is_empty() {
            return self.null();
        }
        self.ptr(move |w| {
            w.u32(v.len() as u32);
            v.iter().for_each(|x| one(w, x));
        })
    }
    /// A security identifier from its bytes.
    pub fn sid(&mut self, sid: &[u8]) -> &mut W {
        self.u32(u32::from(sid[1])).raw(sid)
    }
    pub fn sid_ptr(&mut self, sid: &[u8]) -> &mut W {
        let sid = sid.to_vec();
        self.ptr(move |w| _ = w.sid(&sid))
    }
}

/// Reads parameters; None when they end too early.
pub(crate) struct R<'a> {
    pub b: &'a [u8],
    pub at: usize,
}

impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> R<'a> {
        R { b, at: 0 }
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let r = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(r)
    }
    pub fn align(&mut self, n: usize) -> &mut Self {
        self.at = self.at.next_multiple_of(n);
        self
    }
    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.align(2).take(2)?.try_into().ok()?))
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.align(4).take(4)?.try_into().ok()?))
    }
    /// The body of a string (conformant and varying).
    pub fn str(&mut self) -> Option<String> {
        let (_, _, n) = (self.u32()?, self.u32()?, self.u32()?);
        Some(narrow(self.take((n as usize).checked_mul(2)?)?).trim_end_matches('\0').to_string())
    }
    /// A string behind a pointer that stands alone.
    pub fn str_ptr(&mut self) -> Option<Option<String>> {
        if self.u32()? == 0 { Some(None) } else { Some(Some(self.str()?)) }
    }
    /// The fixed part of an RPC_UNICODE_STRING: does text follow?
    pub fn string(&mut self) -> Option<bool> {
        self.align(4);
        self.u16()?;
        self.u16()?;
        Some(self.u32()? != 0)
    }
    /// An RPC_UNICODE_STRING that stands alone.
    pub fn whole_string(&mut self) -> Option<String> {
        if self.string()? { self.str() } else { Some(String::new()) }
    }
    pub fn strings(&mut self, n: usize) -> Option<Vec<String>> {
        let there: Vec<bool> = (0..n.min(1000)).map(|_| self.string()).collect::<Option<_>>()?;
        there.into_iter().map(|t| if t { self.str() } else { Some(String::new()) }).collect()
    }
    pub fn sid(&mut self) -> Option<Vec<u8>> {
        let n = self.u32()? as usize;
        Some(self.take(8 + 4 * n.min(15))?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pointers_follow_their_value() {
        let mut w = W::default();
        w.list(vec!["ab", "c"], |w, s| _ = w.string(s)).end().u32(7);
        let mut r = R::new(&w.b);
        assert_eq!((r.u32(), r.u32().is_some(), r.u32()), (Some(2), true, Some(2)));
        assert_eq!(r.strings(2).unwrap(), ["ab", "c"]);
        assert_eq!(r.u32(), Some(7));
    }
}
