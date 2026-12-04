//! A pairing's method list, held compactly in RAM.
//!
//! `ConnectSlot::allowed_methods` was a `Vec<String>`: about six names, seven
//! heap blocks, for every pairing of every master, all held at once. Nearly
//! every name is one of the compact record's [`METHODS_V1`], so a set holds
//! those as bits of a mask, any other name as a string, and the stored order
//! only where it is not the canonical one (known names in table order, then
//! the others as stored), as the record does. A new pairing's list and a
//! TOFU-upgraded one are canonical, so they need no heap at all.
//!
//! It is still a list, not a set, wherever that is observable: it keeps the
//! order it was given (Sapwood shows it), compares in order, and keeps a name
//! given twice, an empty one, or any number of them. The legacy JSON shape
//! reads such lists, and Soft mode writes whatever a patch carries, so
//! nothing here may drop or reorder a name. Validation (`slot_codec`'s
//! `validate_methods`) is where such lists are refused, as before.
//!
//! Representation: the first occurrence of each [`METHODS_V1`] name is a mask
//! bit; every other entry (another name, or a second occurrence of a known
//! one) goes to `other`, in stored order. The canonical list is the mask's
//! names in table order followed by `other`. When the stored list differs,
//! its order is kept as, for each stored position, the index of its name in
//! the canonical list: packed four bits a position into one word for a list
//! of up to sixteen (a TOFU upgrade puts `sign_event` first, so the commonest
//! upgraded list needs it), and in the rare part beyond that.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::de::{SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::pairing_record::METHODS_V1;

/// The names a set holds as bits ([`METHODS_V1`], the record's table).
const KNOWN: usize = METHODS_V1.len();

fn bit_of(name: &str) -> Option<usize> {
    METHODS_V1.iter().position(|m| *m == name)
}

/// A pairing's allowed methods. See the module documentation.
#[derive(Clone, Default)]
pub struct MethodSet {
    /// Bit `n` set: `METHODS_V1[n]` is in the list (its first occurrence).
    mask: u32,
    /// A list of at most [`PACKED`] entries not in canonical order: position
    /// `i`'s canonical index in bits `4i..4i+4`. Zero when the list is
    /// canonical or longer (no permutation of two or more entries other than
    /// the identity packs to zero, since two positions cannot both hold 0).
    packed: u64,
    /// Everything else, rarely present: names not held as bits, and the
    /// order of a longer list. `None` when there is neither.
    rare: Option<Box<Rare>>,
}

/// The longest list whose order fits `packed`.
const PACKED: usize = 16;

#[derive(Clone)]
struct Rare {
    /// Entries not held as bits, in stored order.
    other: Vec<String>,
    /// For a list longer than [`PACKED`] not in canonical order, each stored
    /// position's canonical index; empty otherwise.
    order: Vec<u32>,
}

impl MethodSet {
    /// The empty list.
    pub const fn new() -> Self {
        MethodSet { mask: 0, packed: 0, rare: None }
    }

    /// The list of `names`, in that order, every entry kept.
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let names: Vec<&str> = names.into_iter().collect();
        Self::build(&names)
    }

    /// [`Self::from_names`] behind one non-generic body over a slice, which
    /// every constructor and mutator shares (a firmware image pays for each
    /// iterator type a generic body is built for).
    #[inline(never)]
    fn build(names: &[&str]) -> Self {
        let mut mask = 0u32;
        let mut other: Vec<String> = Vec::new();
        // Each stored entry: a bit number, or KNOWN + its place in `other`.
        let mut slots: Vec<u32> = Vec::new();
        for &name in names {
            match bit_of(name) {
                Some(bit) if mask & (1 << bit) == 0 => {
                    mask |= 1 << bit;
                    slots.push(bit as u32);
                }
                _ => {
                    slots.push((KNOWN + other.len()) as u32);
                    other.push(String::from(name));
                }
            }
        }
        let known = mask.count_ones() as usize;
        let canonical = |slot: u32| -> u32 {
            let slot = slot as usize;
            if slot < KNOWN {
                (mask & ((1u32 << slot) - 1)).count_ones()
            } else {
                (known + slot - KNOWN) as u32
            }
        };
        let in_order = slots.iter().enumerate().all(|(i, &s)| canonical(s) as usize == i);
        let mut packed = 0u64;
        let mut order: Vec<u32> = Vec::new();
        if !in_order && slots.len() <= PACKED {
            for (i, &s) in slots.iter().enumerate() {
                packed |= u64::from(canonical(s)) << (4 * i);
            }
        } else if !in_order {
            order = slots.iter().map(|&s| canonical(s)).collect();
        }
        let rare = if other.is_empty() && order.is_empty() {
            None
        } else {
            other.shrink_to_fit();
            Some(Box::new(Rare { other, order }))
        };
        MethodSet { mask, packed, rare }
    }

    fn known(&self) -> usize {
        self.mask.count_ones() as usize
    }

    fn other(&self) -> &[String] {
        self.rare.as_ref().map_or(&[], |r| r.other.as_slice())
    }

    fn order(&self) -> &[u32] {
        self.rare.as_ref().map_or(&[], |r| r.order.as_slice())
    }

    /// The name at canonical index `i`.
    fn canonical(&self, i: usize) -> &str {
        let known = self.known();
        if i < known {
            let mut seen = 0;
            for (bit, name) in METHODS_V1.iter().enumerate() {
                if self.mask & (1 << bit) != 0 {
                    if seen == i {
                        return name;
                    }
                    seen += 1;
                }
            }
            unreachable!("index below the mask's count")
        } else {
            &self.other()[i - known]
        }
    }

    /// How many entries the list holds.
    pub fn len(&self) -> usize {
        self.known() + self.other().len()
    }

    pub fn is_empty(&self) -> bool {
        self.mask == 0 && self.rare.is_none()
    }

    /// Stored position `i`'s index in the canonical list.
    fn position(&self, i: usize) -> usize {
        if self.packed != 0 {
            ((self.packed >> (4 * i)) & 0xf) as usize
        } else {
            self.order().get(i).map_or(i, |&p| p as usize)
        }
    }

    /// Whether `name` is in the list.
    pub fn contains(&self, name: &str) -> bool {
        match bit_of(name) {
            Some(bit) => self.mask & (1 << bit) != 0,
            None => self.other().iter().any(|m| m == name),
        }
    }

    /// The entries, in stored order.
    pub fn iter(&self) -> Iter<'_> {
        Iter { set: self, at: 0, len: self.len() }
    }

    /// The entries as strings, in stored order.
    pub fn to_vec(&self) -> Vec<String> {
        self.iter().map(String::from).collect()
    }

    /// Append `name` at the end, as `Vec::push` would.
    pub fn push(&mut self, name: impl AsRef<str>) {
        let mut names: Vec<&str> = self.iter().collect();
        names.push(name.as_ref());
        let next = Self::build(&names);
        *self = next;
    }

    /// Insert `name` at `index`, as `Vec::insert` would (and, like it,
    /// panic past the end).
    pub fn insert(&mut self, index: usize, name: impl AsRef<str>) {
        let mut names: Vec<&str> = self.iter().collect();
        names.insert(index, name.as_ref());
        let next = Self::build(&names);
        *self = next;
    }

    /// Keep the entries `keep` returns true for, in order. Like
    /// `Vec::retain`, `keep` sees each entry once, in stored order.
    pub fn retain(&mut self, mut keep: impl FnMut(&str) -> bool) {
        let kept: Vec<&str> = self.iter().filter(|m| keep(m)).collect();
        if kept.len() != self.len() {
            let next = Self::build(&kept);
            *self = next;
        }
    }

    /// Empty the list.
    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

/// Iterator over a [`MethodSet`]'s entries in stored order.
pub struct Iter<'a> {
    set: &'a MethodSet,
    at: usize,
    len: usize,
}

impl<'a> Iterator for Iter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        if self.at >= self.len {
            return None;
        }
        let i = self.at;
        self.at += 1;
        Some(self.set.canonical(self.set.position(i)))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.len - self.at;
        (n, Some(n))
    }
}

impl ExactSizeIterator for Iter<'_> {}

impl<'a> IntoIterator for &'a MethodSet {
    type Item = &'a str;
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Iter<'a> {
        self.iter()
    }
}

impl PartialEq for MethodSet {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for MethodSet {}

impl PartialEq<Vec<String>> for MethodSet {
    fn eq(&self, other: &Vec<String>) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter().map(String::as_str))
    }
}

impl PartialEq<MethodSet> for Vec<String> {
    fn eq(&self, other: &MethodSet) -> bool {
        other == self
    }
}

impl<const N: usize> PartialEq<[&str; N]> for MethodSet {
    fn eq(&self, other: &[&str; N]) -> bool {
        self.len() == N && self.iter().eq(other.iter().copied())
    }
}

impl fmt::Debug for MethodSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl From<Vec<String>> for MethodSet {
    fn from(names: Vec<String>) -> Self {
        Self::from_names(names.iter().map(String::as_str))
    }
}

impl From<&[String]> for MethodSet {
    fn from(names: &[String]) -> Self {
        Self::from_names(names.iter().map(String::as_str))
    }
}

impl From<&[&str]> for MethodSet {
    fn from(names: &[&str]) -> Self {
        Self::from_names(names.iter().copied())
    }
}

impl<const N: usize> From<[&str; N]> for MethodSet {
    fn from(names: [&str; N]) -> Self {
        Self::from_names(names.iter().copied())
    }
}

impl From<&MethodSet> for Vec<String> {
    fn from(set: &MethodSet) -> Self {
        set.to_vec()
    }
}

impl FromIterator<String> for MethodSet {
    fn from_iter<I: IntoIterator<Item = String>>(iter: I) -> Self {
        let names: Vec<String> = iter.into_iter().collect();
        Self::from(names)
    }
}

impl<'a> FromIterator<&'a str> for MethodSet {
    fn from_iter<I: IntoIterator<Item = &'a str>>(iter: I) -> Self {
        Self::from_names(iter)
    }
}

impl Serialize for MethodSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for name in self.iter() {
            seq.serialize_element(name)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for MethodSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Names;
        impl<'de> Visitor<'de> for Names {
            type Value = MethodSet;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of method names")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<MethodSet, A::Error> {
                let mut names: Vec<String> = Vec::new();
                while let Some(name) = seq.next_element::<String>()? {
                    names.push(name);
                }
                Ok(MethodSet::from(names))
            }
        }
        deserializer.deserialize_seq(Names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    /// Names drawn by the model test: known ones (some twice in a row of the
    /// table), unknown ones, an empty one and a long one.
    fn pool() -> Vec<String> {
        let mut p: Vec<String> = METHODS_V1.iter().map(|m| m.to_string()).collect();
        p.extend(["custom", "heartwood_note_put", "", "another_one"].iter().map(|m| m.to_string()));
        p.push("x".repeat(70));
        p
    }

    /// A small deterministic generator (no RNG dependency in common).
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((self.0 >> 33) as usize) % n
        }
    }

    fn agrees(set: &MethodSet, model: &Vec<String>) {
        assert_eq!(set.len(), model.len());
        assert_eq!(set.is_empty(), model.is_empty());
        assert!(set.iter().eq(model.iter().map(String::as_str)), "{set:?} != {model:?}");
        assert_eq!(&set.to_vec(), model);
        assert!(set == model);
        for name in pool() {
            assert_eq!(set.contains(&name), model.contains(&name), "{name}");
        }
        // Equality is order-sensitive and agrees with the vector's.
        assert_eq!(*set, MethodSet::from(model.clone()));
        assert_eq!(serde_json::to_string(set).unwrap(), serde_json::to_string(model).unwrap());
        let back: MethodSet = serde_json::from_str(&serde_json::to_string(model).unwrap()).unwrap();
        assert_eq!(&back, set);
        assert_eq!(format!("{set:?}"), format!("{model:?}"));
    }

    #[test]
    fn behaves_as_the_vector_it_replaces_under_every_operation() {
        let pool = pool();
        let mut rng = Lcg(0x5eed);
        for round in 0..400 {
            let mut model: Vec<String> = Vec::new();
            let mut set = MethodSet::new();
            let start = rng.next(40);
            for _ in 0..start {
                model.push(pool[rng.next(pool.len())].clone());
            }
            if round % 2 == 0 {
                set = MethodSet::from(model.clone());
            } else {
                for m in &model {
                    set.push(m);
                }
            }
            agrees(&set, &model);
            for _ in 0..12 {
                match rng.next(5) {
                    0 => {
                        let name = pool[rng.next(pool.len())].clone();
                        set.push(&name);
                        model.push(name);
                    }
                    1 => {
                        let name = pool[rng.next(pool.len())].clone();
                        let at = rng.next(model.len() + 1);
                        set.insert(at, &name);
                        model.insert(at, name);
                    }
                    2 => {
                        let drop = pool[rng.next(pool.len())].clone();
                        let mut seen = Vec::new();
                        set.retain(|m| {
                            seen.push(m.to_string());
                            m != drop
                        });
                        assert_eq!(seen, model, "retain sees every entry once, in order");
                        model.retain(|m| *m != drop);
                    }
                    3 if rng.next(8) == 0 => {
                        set.clear();
                        model.clear();
                    }
                    _ => {
                        let other: Vec<String> = model.iter().rev().cloned().collect();
                        assert_eq!(set == MethodSet::from(other.clone()), *model == other);
                    }
                }
                agrees(&set, &model);
            }
        }
    }

    #[test]
    fn the_common_lists_hold_no_heap() {
        let fresh = MethodSet::from(crate::policy::CONNECT_SAFE_METHODS);
        assert!(fresh.rare.is_none() && fresh.packed == 0);
        let mut upgraded = fresh.clone();
        upgraded.insert(0, "sign_event");
        assert!(upgraded.rare.is_none(), "an order of up to sixteen is inline");
        assert_ne!(upgraded.packed, 0);
        assert_eq!(upgraded.iter().next(), Some("sign_event"));
        let strict = MethodSet::from(["get_public_key", "sign_event", "nip44_encrypt", "nip44_decrypt"]);
        assert!(strict.rare.is_none());
        let all: Vec<&str> = METHODS_V1.iter().rev().copied().collect();
        let reversed = MethodSet::from(all.as_slice());
        assert!(reversed.rare.as_ref().is_some_and(|r| r.other.is_empty() && r.order.len() == METHODS_V1.len()));
        assert!(reversed.iter().eq(all.iter().copied()));
    }

    #[test]
    fn duplicates_empty_and_unknown_names_are_kept_in_place() {
        let names = vec!["sign_event", "custom", "sign_event", "", "get_public_key", "custom"];
        let set = MethodSet::from(names.as_slice());
        assert!(set.iter().eq(names.iter().copied()));
        assert_eq!(set.len(), 6);
        assert!(set.contains("") && set.contains("custom") && !set.contains("ping"));
        let mut once = set.clone();
        once.retain(|m| m != "sign_event");
        assert_eq!(once, ["custom", "", "get_public_key", "custom"]);
        assert_ne!(set, MethodSet::from(["custom", "sign_event", "sign_event", "", "get_public_key", "custom"]));
    }
}
