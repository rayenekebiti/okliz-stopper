// Answers the referee's requests by calling the functions listed in the interface file. It is
// compiled together with the submission. adapters/README.md describes the protocol.
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, LinkedList, VecDeque};
use std::fs::File;
use std::hash::Hash;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::FromRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::Arc;

include!("/tmp/calls.rs");

/// A value on its way in or out.
#[derive(Clone)]
enum V { Null, Bool(bool), Int(String), Float(f64), Str(String), Seq(char, Vec<V>), Map(Vec<(V, V)>), Err(String), Bad(&'static str) }

// ------------------------------------------------------------ JSON, as Python writes it

enum J { Null, Bool(bool), Num(String), Str(String), Arr(Vec<J>) }
struct Reader<'a> { s: &'a [u8], at: usize }

impl Reader<'_> {
    fn skip(&mut self) { while matches!(self.s.get(self.at), Some(b' ' | b',' | b'\n')) { self.at += 1 } }
    fn value(&mut self) -> Result<J, String> {
        self.skip();
        let start = self.at;
        match self.s.get(self.at).ok_or("cut short")? {
            b'[' => {
                self.at += 1;
                let mut out = vec![];
                loop {
                    self.skip();
                    if self.s.get(self.at) == Some(&b']') { self.at += 1; return Ok(J::Arr(out)) }
                    out.push(self.value()?);
                }
            }
            b'"' => self.text().map(J::Str),
            _ => {
                while matches!(self.s.get(self.at), Some(c) if c.is_ascii_alphanumeric() || b"+-.".contains(c)) { self.at += 1 }
                match std::str::from_utf8(&self.s[start..self.at]).unwrap() {
                    "null" => Ok(J::Null), "true" => Ok(J::Bool(true)), "false" => Ok(J::Bool(false)),
                    "" => Err("unexpected JSON".into()), n => Ok(J::Num(n.into())),
                }
            }
        }
    }
    fn hex(&mut self) -> Result<u32, String> {
        let h = self.s.get(self.at..self.at + 4).and_then(|h| std::str::from_utf8(h).ok()).ok_or("bad escape")?;
        self.at += 4;
        u32::from_str_radix(h, 16).map_err(|e| e.to_string())
    }
    fn text(&mut self) -> Result<String, String> {
        self.at += 1;
        let mut out = vec![];
        loop {
            let c = *self.s.get(self.at).ok_or("cut short")?;
            self.at += 1;
            match c {
                b'"' => return String::from_utf8(out).map_err(|e| e.to_string()),
                b'\\' => {
                    let e = *self.s.get(self.at).ok_or("cut short")?;
                    self.at += 1;
                    let c = match e {
                        b'n' => '\n', b't' => '\t', b'r' => '\r', b'b' => '\u{8}', b'f' => '\u{c}',
                        b'u' => {
                            let mut c = self.hex()?;
                            if (0xd800..0xdc00).contains(&c) { self.at += 2; c = 0x10000 + ((c - 0xd800) << 10) + (self.hex()?.wrapping_sub(0xdc00) & 0x3ff) }
                            char::from_u32(c).ok_or("bad character")?
                        }
                        other => other as char,
                    };
                    out.extend(c.encode_utf8(&mut [0; 4]).bytes());
                }
                c => out.push(c),
            }
        }
    }
}

fn decode(j: J, made: &mut Vec<Option<V>>, shared: bool) -> Result<V, String> {
    let mut items = match j {
        J::Null => return Ok(V::Null),
        J::Bool(b) => return Ok(V::Bool(b)),
        J::Str(s) => return Ok(V::Str(s)),
        J::Num(n) if n.contains(['.', 'e', 'E']) => return n.parse().map(V::Float).map_err(|_| n),
        J::Num(n) => return Ok(V::Int(n)),
        J::Arr(items) => items.into_iter(),
    };
    let tag = match items.next() { Some(J::Str(t)) => t, _ => return Err("untagged data".into()) };
    if tag == "u" { return Err("Rust text cannot hold half a character".into()) }
    if tag == "r" {     // Rust values own what they hold, so a shared container arrives as copies
        let Some(J::Num(n)) = items.next() else { return Err("bad reference".into()) };
        return n.parse().ok().and_then(|n: usize| made.get(n).cloned().flatten()).ok_or("a container inside itself".into());
    }
    let slot = made.len();
    made.push(None);
    let out = if tag == "d" {
        let mut out = vec![];
        for pair in items {
            let J::Arr(pair) = pair else { return Err("bad dict".into()) };
            let mut pair = pair.into_iter();
            let (Some(k), Some(v)) = (pair.next(), pair.next()) else { return Err("bad dict".into()) };
            out.push((decode(k, made, shared)?, decode(v, made, shared)?));
        }
        V::Map(out)
    } else {
        V::Seq(tag.chars().next().unwrap_or('?'), items.map(|x| decode(x, made, shared)).collect::<Result<_, _>>()?)
    };
    if shared { made[slot] = Some(out.clone()) }
    Ok(out)
}

fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => { out.push('\\'); out.push(c) }
            c if (c as u32) < 32 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn encode(v: &V, out: &mut String) -> Result<(), String> {
    match v {
        V::Null => out.push_str("null"),
        V::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        V::Int(n) => out.push_str(n),
        V::Float(x) if x.is_finite() => out.push_str(&format!("{x:?}")),
        V::Float(_) => out.push_str("NaN"),         // the referee refuses it
        V::Str(s) => quote(s, out),
        V::Seq(tag, items) => {
            out.push_str(&format!("[\"{tag}\""));
            for x in items { out.push(','); encode(x, out)? }
            out.push(']');
        }
        V::Map(items) => {
            out.push_str("[\"d\"");
            for (k, x) in items { out.push_str(",["); encode(k, out)?; out.push(','); encode(x, out)?; out.push(']') }
            out.push(']');
        }
        V::Err(_) => return Err(NOT_DATA.into()),
        V::Bad(why) => return Err((*why).into()),
    }
    Ok(())
}

// ------------------------------------------------------------ Rust types

const TWO_NONES: &str = "None and Some(None), or Some(()), would both be None in Python";
/// Python keys and set items cannot be lists, so there lists become tuples.
fn key(v: V) -> V { match v { V::Seq('l' | 't', x) => V::Seq('t', x.into_iter().map(key).collect()), v => v } }
trait In: Clone { fn read(v: V) -> Result<Self, String>; }
trait Out { fn out(&self) -> V; }

/// Only the outermost `Err` is the function's error: `Ok(Err(..))` and `Some(Err(..))` succeeded.
fn inside(v: V) -> V { if let V::Err(_) = v { V::Bad(NOT_DATA) } else { v } }
const NOT_DATA: &str = "an Err inside a result is not plain data";

macro_rules! whole { ($($t:ty)*) => { $(
    impl In for $t { fn read(v: V) -> Result<Self, String> { match v {
        V::Int(n) => n.parse().map_err(|_| format!("{n} does not fit {}", stringify!($t))), _ => Err(concat!("not a whole number for ", stringify!($t)).into()) } } }
    impl Out for $t { fn out(&self) -> V { V::Int(self.to_string()) } }
)* } }
whole!(i8 i16 i32 i64 i128 isize u8 u16 u32 u64 u128 usize);

impl In for f64 { fn read(v: V) -> Result<Self, String> { match v {
    V::Float(x) => Ok(x), V::Int(n) if n.parse().is_ok_and(|n: i64| n.unsigned_abs() <= 1 << 53) => Ok(n.parse().unwrap()), _ => Err("not an f64".into()) } } }
/// The nearest one, as when Rust reads the same digits in source code.
impl In for f32 { fn read(v: V) -> Result<Self, String> {
    let x = f64::read(v)? as f32;
    if x.is_finite() { Ok(x) } else { Err("too large for an f32".into()) } } }
/// Borrowed inside something else. Their owner is never freed: a call is short, and so is this process.
impl In for &'static str { fn read(v: V) -> Result<Self, String> { String::read(v).map(|s| &*s.leak()) } }
impl<T: In + 'static> In for &'static [T] { fn read(v: V) -> Result<Self, String> { Vec::read(v).map(|x| &*x.leak()) } }
impl In for bool { fn read(v: V) -> Result<Self, String> { if let V::Bool(b) = v { Ok(b) } else { Err("not a bool".into()) } } }
impl In for String { fn read(v: V) -> Result<Self, String> { if let V::Str(s) = v { Ok(s) } else { Err("not text".into()) } } }
impl In for char { fn read(v: V) -> Result<Self, String> {
    let s = String::read(v)?;
    let mut c = s.chars();
    match (c.next(), c.next()) { (Some(c), None) => Ok(c), _ => Err("not one character".into()) } } }
impl<T: In> In for Option<T> { fn read(v: V) -> Result<Self, String> { match v {
    V::Null if T::read(V::Null).is_ok() => Err(TWO_NONES.into()), V::Null => Ok(None), v => T::read(v).map(Some) } } }
impl<T: In> In for Vec<T> { fn read(v: V) -> Result<Self, String> { match v {
    V::Seq('l' | 't', x) => x.into_iter().map(T::read).collect(), _ => Err("not a list".into()) } } }
impl<T: In> In for VecDeque<T> { fn read(v: V) -> Result<Self, String> { Vec::read(v).map(Self::from) } }
impl<T: In> In for LinkedList<T> { fn read(v: V) -> Result<Self, String> { Vec::read(v).map(Self::from_iter) } }
impl<T: In, const N: usize> In for [T; N] { fn read(v: V) -> Result<Self, String> {
    Vec::<T>::read(v)?.try_into().map_err(|x: Vec<T>| format!("{} items instead of {N}", x.len())) } }

impl Out for f64 { fn out(&self) -> V { V::Float(*self) } }
impl Out for f32 { fn out(&self) -> V { V::Float(*self as f64) } }
impl Out for bool { fn out(&self) -> V { V::Bool(*self) } }
impl Out for char { fn out(&self) -> V { V::Str(self.to_string()) } }
impl Out for str { fn out(&self) -> V { V::Str(self.into()) } }
impl Out for String { fn out(&self) -> V { V::Str(self.clone()) } }
impl Out for () { fn out(&self) -> V { V::Null } }
impl<T: Out + ?Sized> Out for &T { fn out(&self) -> V { (**self).out() } }
impl<T: Out + ?Sized> Out for &mut T { fn out(&self) -> V { (**self).out() } }
impl<T: Out + ?Sized> Out for Box<T> { fn out(&self) -> V { (**self).out() } }
impl<T: Out + ?Sized> Out for Rc<T> { fn out(&self) -> V { (**self).out() } }
impl<T: Out + ?Sized> Out for Arc<T> { fn out(&self) -> V { (**self).out() } }
impl<T: Out + ToOwned + ?Sized> Out for Cow<'_, T> { fn out(&self) -> V { (**self).out() } }
impl<T: Out> Out for VecDeque<T> { fn out(&self) -> V { V::Seq('l', self.iter().map(T::out).collect()) } }
impl<T: Out> Out for LinkedList<T> { fn out(&self) -> V { V::Seq('l', self.iter().map(T::out).collect()) } }
impl<T: Out> Out for [T] { fn out(&self) -> V { V::Seq('l', self.iter().map(T::out).collect()) } }
impl<T: Out> Out for Vec<T> { fn out(&self) -> V { self[..].out() } }
impl<T: Out, const N: usize> Out for [T; N] { fn out(&self) -> V { self[..].out() } }
impl<T: Out> Out for Option<T> { fn out(&self) -> V { match self.as_ref().map(T::out) { None => V::Null, Some(V::Null) => V::Bad(TWO_NONES), Some(v) => inside(v) } } }
impl<T: Out, E: std::fmt::Display> Out for Result<T, E> { fn out(&self) -> V { match self { Ok(x) => inside(x.out()), Err(e) => V::Err(e.to_string()) } } }

macro_rules! sets { ($($t:ident: $($b:path),*;)*) => { $(
    impl<T: In $(+ $b)*> In for $t<T> { fn read(v: V) -> Result<Self, String> { match v {
        V::Seq('s', x) => x.into_iter().map(T::read).collect(), _ => Err("not a set".into()) } } }
    impl<T: Out> Out for $t<T> { fn out(&self) -> V { V::Seq('s', self.iter().map(|x| key(x.out())).collect()) } }
)* } }
sets!(HashSet: Eq, Hash; BTreeSet: Ord;);
macro_rules! maps { ($($t:ident: $($b:path),*;)*) => { $(
    impl<K: In $(+ $b)*, X: In> In for $t<K, X> { fn read(v: V) -> Result<Self, String> { match v {
        V::Map(x) => x.into_iter().map(|(k, x)| Ok((K::read(k)?, X::read(x)?))).collect(), _ => Err("not a dict".into()) } } }
    impl<K: Out, X: Out> Out for $t<K, X> { fn out(&self) -> V { V::Map(self.iter().map(|(k, x)| (key(k.out()), x.out())).collect()) } }
)* } }
maps!(HashMap: Eq, Hash; BTreeMap: Ord;);

// ------------------------------------------------------------ calling

/// How an argument is passed: by value, or lent from a value we keep, to look at afterwards.
trait Arg<'a> { type Own: In + Out; fn lend(own: &'a mut Self::Own) -> Self; }
macro_rules! by_value { ($([$($g:tt)*] $t:ty;)*) => { $(
    impl<'a, $($g)*> Arg<'a> for $t { type Own = $t; fn lend(own: &'a mut $t) -> $t { own.clone() } }
)* } }
by_value!([] i8; [] i16; [] i32; [] i64; [] i128; [] isize; [] u8; [] u16; [] u32; [] u64; [] u128; [] usize;
    [] f64; [] f32; [] bool; [] char; [] String; [T: In + Out] Option<T>; [T: In + Out] Vec<T>; [T: In + Out] VecDeque<T>; [T: In + Out] LinkedList<T>; [T: In + Out, const N: usize] [T; N];
    [T: In + Out + Eq + Hash] HashSet<T>; [T: In + Out + Ord] BTreeSet<T>;
    [K: In + Out + Eq + Hash, X: In + Out] HashMap<K, X>; [K: In + Out + Ord, X: In + Out] BTreeMap<K, X>;);
impl<'a, T: In + Out> Arg<'a> for &'a T { type Own = T; fn lend(own: &'a mut T) -> &'a T { own } }
impl<'a, T: In + Out> Arg<'a> for &'a mut T { type Own = T; fn lend(own: &'a mut T) -> &'a mut T { own } }
impl<'a, T: In + Out> Arg<'a> for &'a [T] { type Own = Vec<T>; fn lend(own: &'a mut Vec<T>) -> &'a [T] { own } }
impl<'a, T: In + Out> Arg<'a> for &'a mut [T] { type Own = Vec<T>; fn lend(own: &'a mut Vec<T>) -> &'a mut [T] { own } }
impl<'a> Arg<'a> for &'a str { type Own = String; fn lend(own: &'a mut String) -> &'a str { own } }

trait Args<'a> { type Own: Out; fn read(args: Vec<V>) -> Result<Self::Own, String>; }
trait Call<'a, A: Args<'a>, R> { fn call(self, own: &'a mut A::Own) -> R; }

macro_rules! tuples { ($(($($t:ident $i:tt),*))*) => { $(
    impl<$($t: In),*> In for ($($t,)*) { fn read(v: V) -> Result<Self, String> {
        let V::Seq('t' | 'l', x) = v else { return Err("not a tuple".into()) };
        if x.len() != [$($i),*].len() { return Err(format!("{} items for a tuple of {}", x.len(), [$($i),*].len())) }
        let mut x = x.into_iter();
        Ok(($($t::read(x.next().unwrap())?,)*)) } }
    impl<'a, $($t: In + Out),*> Arg<'a> for ($($t,)*) { type Own = Self; fn lend(own: &'a mut Self) -> Self { own.clone() } }
    impl<$($t: Out),*> Out for ($($t,)*) { fn out(&self) -> V { V::Seq('t', vec![$(self.$i.out()),*]) } }
    impl<'a, $($t: Arg<'a>),*> Args<'a> for ($($t,)*) { type Own = ($($t::Own,)*);
        fn read(args: Vec<V>) -> Result<Self::Own, String> { <Self::Own as In>::read(V::Seq('t', args)) } }
    impl<'a, $($t: Arg<'a>,)* R, F: FnOnce($($t),*) -> R> Call<'a, ($($t,)*), R> for F {
        fn call(self, own: &'a mut ($($t::Own,)*)) -> R { self($($t::lend(&mut own.$i)),*) } }
)* } }
tuples!((A 0) (A 0, B 1) (A 0, B 1, C 2) (A 0, B 1, C 2, D 3) (A 0, B 1, C 2, D 3, E 4) (A 0, B 1, C 2, D 3, E 4, G 5) (A 0, B 1, C 2, D 3, E 4, G 5, H 6) (A 0, B 1, C 2, D 3, E 4, G 5, H 6, I 7));
impl Args<'_> for () { type Own = (); fn read(args: Vec<V>) -> Result<(), String> { if args.is_empty() { Ok(()) } else { Err("it takes no arguments".into()) } } }
impl<'a, R, F: FnOnce() -> R> Call<'a, (), R> for F { fn call(self, _: &'a mut ()) -> R { self() } }

#[macro_export]
macro_rules! call { ($args:expr, $after:expr, $f:path; $($t:ty),* $(,)?) => {{
    let mut own = <($($t,)*) as Args>::read($args)?;
    let out = Call::<($($t,)*), _>::call($f, &mut own).out();
    Ok(match out { V::Err(e) => V::Err(e), _ if $after => match own.out() { V::Null => V::Seq('l', vec![]), V::Seq(_, x) => V::Seq('l', x), x => x }, out => out })
}} }

fn answer(line: &[u8]) -> Result<String, String> {
    let J::Arr(request) = (Reader { s: line, at: 0 }).value()? else { return Err("bad request".into()) };
    let mut request = request.into_iter();
    let (Some(J::Str(mode)), Some(J::Str(target)), Some(given)) = (request.next(), request.next(), request.next()) else { return Err("bad request".into()) };
    if mode != "result" && mode != "args" { return Err(format!("Rust functions have no {mode}")) }
    let shared = line.windows(4).any(|w| w == b"[\"r\"");
    let V::Seq(_, mut both) = decode(given, &mut vec![], shared)? else { return Err("bad request".into()) };
    let (Some(V::Map(named)), Some(V::Seq(_, args))) = (both.pop(), both.pop()) else { return Err("bad request".into()) };
    if !named.is_empty() { return Err("Rust has no named arguments".into()) }
    let error = |kind: &str, message: &str| {
        let list = |x: Vec<V>| V::Seq('l', x);
        let name = V::Str(kind.into());
        ("error", list(vec![name.clone(), V::Str(message.into()), list(vec![name])]))
    };
    let (kind, value) = match catch_unwind(AssertUnwindSafe(|| dispatch(&target, args, mode == "args"))) {
        Ok(Ok(V::Err(message))) => error("Err", &message),
        Ok(value) => ("ok", value?),
        Err(p) => error("panic", p.downcast_ref::<String>().map(String::as_str).or(p.downcast_ref::<&str>().copied()).unwrap_or("")),
    };
    let mut out = format!("{{\"{kind}\":");
    encode(&value, &mut out)?;
    Ok(out + "}\n")
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let (rx, mut tx) = unsafe { (File::from_raw_fd(3), File::from_raw_fd(4)) };
    for line in BufReader::new(rx).split(b'\n') {
        let reply = answer(&line.unwrap()).unwrap_or_else(|why| {
            let mut out = "{\"bad\":".to_string();
            quote(&why, &mut out);
            out + "}\n"
        });
        tx.write_all(reply.as_bytes()).unwrap();
    }
}
