// common/src/backup.rs
//
// Backup payload types shared between firmware and heartwoodd.
// The backup JSON is the plaintext inside the encrypted envelope.
#[allow(unused_imports)]
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use serde::{Deserialize, Serialize};

use crate::note_store::{NoteMeta, NoteStore};
use crate::policy::ConnectSlot;

/// How many inventory entries a backup may carry. The locker's own ceiling
/// (`note_store::MAX_NOTES`) is 16, so this is not a truncation in practice.
/// It is the same number written down on the wire side so a hostile or
/// corrupt file cannot make a reader allocate without bound.
pub const MAX_NOTE_INVENTORY: usize = 16;

/// A non-spendable record of one bearer note the locker held when the backup
/// was taken.
///
/// This exists because of the asymmetry at the heart of the note locker: a
/// seed is a key and copies safely, but a bearer note IS its secret, so a
/// restored copy of one is a double spend. Notes therefore stay out of
/// backups as money. What goes in is this: enough to make a dead board a
/// legible, provable loss: what existed, how much, at which mint, in what
/// state, and nothing with which to move a satoshi.
///
/// `commitment` (`note_store::note_commitment_hex`) is the identifier the
/// issuing mint already files the note under. For an ordinary note that is
/// `sha256(k1)`; for a note paid to one of this device's own keys it is that
/// key's x-only public key, which is what the mint recovers from a spend.
/// `key_index` being non-null is what distinguishes the second case from the
/// first. It is deliberately not called `secret_hash`: for half the notes
/// here it is not a hash of anything, and a name that says otherwise invites
/// a reader to check it the wrong way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteInventoryEntry {
    /// Note id: 8 lowercase hex characters.
    pub id: String,
    /// 64 lowercase hex characters. A commitment, never a preimage.
    pub commitment: String,
    /// `pending` | `confirmed` | `spent`.
    pub state: String,
    pub amount_msat: u64,
    /// The note's withdraw endpoint, path and all. At most 64 bytes.
    pub host: String,
    /// The note index of the note's key on its share (or legacy branch),
    /// for a note paid to a key; `None` for a note behind a hash.
    pub key_index: Option<u32>,
    pub created_at: u32,
    pub updated_at: u32,
}

impl NoteInventoryEntry {
    /// Build one entry from a note's metadata and its public commitment, as
    /// [`NoteStore::commitments`] pairs them. There is deliberately no
    /// constructor that takes a secret.
    pub fn new(meta: &NoteMeta, commitment: &str) -> Self {
        NoteInventoryEntry {
            id: meta.id.clone(),
            commitment: commitment.to_string(),
            state: meta.state.as_str().to_string(),
            amount_msat: meta.amount_msat,
            host: meta.host.clone(),
            key_index: meta.key.as_ref().map(|k| k.index),
            created_at: meta.created_at,
            updated_at: meta.updated_at,
        }
    }

    /// Shape check, matching the reader's (Sapwood's `isNoteInventory`).
    /// Used on the import side so a malformed inventory is reported rather
    /// than quietly believed. It is never acted on either way.
    pub fn well_formed(&self) -> bool {
        fn lower_hex(s: &str, len: usize) -> bool {
            s.len() == len
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        lower_hex(&self.id, 8)
            && lower_hex(&self.commitment, 64)
            && matches!(self.state.as_str(), "pending" | "confirmed" | "spent")
            && self.host.len() <= crate::note_store::MAX_HOST_LEN
            // The reader is JavaScript and parses these as doubles. An amount
            // above 2^53-1 is unreachable on any real mint (it is nine million
            // bitcoin) but it would not survive the trip, so it is malformed
            // here rather than a silent difference of opinion there.
            && self.amount_msat <= MAX_SAFE_INTEGER
            && u64::from(self.created_at) <= MAX_SAFE_INTEGER
            && u64::from(self.updated_at) <= MAX_SAFE_INTEGER
    }
}

/// `Number.MAX_SAFE_INTEGER`. The backup's reader is JavaScript.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Build the inventory a backup carries, from the locker.
///
/// Takes the store by shared reference and can therefore change nothing.
/// Only notes this boot can actually read appear: a record still sealed
/// under a key the device has not been given is not in the store, and
/// inventing a line for it would be exactly the dishonesty this feature
/// exists to remove. Entries that could not survive the reader's own shape
/// check are dropped rather than emitted, so one impossible note cannot make
/// a whole backup file unparseable.
pub fn build_note_inventory(store: &NoteStore) -> Vec<NoteInventoryEntry> {
    store
        .commitments()
        .iter()
        .map(|(meta, commitment)| NoteInventoryEntry::new(meta, commitment))
        .filter(|entry| entry.well_formed())
        .take(MAX_NOTE_INVENTORY)
        .collect()
}

/// A carried inventory as the import side sees it.
///
/// A backup's job is to restore identities and pairings. The inventory is a
/// record of something that is already gone, so it must never be able to stop
/// that job: a file written by a future firmware, or corrupted in storage,
/// still has to give an owner their app slots back. Hence the variants other
/// than `Entries`, and hence [`BackupPayload`]'s deserialiser accepting any
/// well-formed JSON at all here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoteInventory {
    /// Entries this firmware understands, no more than
    /// [`MAX_NOTE_INVENTORY`] of them when read from a file. Well-formedness
    /// is a separate question, reported by [`InventoryReport::malformed`].
    Entries(Vec<NoteInventoryEntry>),
    /// More entries than any locker holds, each one readable: counted as
    /// they were read, and not kept.
    OverCap { entries: usize, malformed: usize },
    /// Something was in the field and it was not a list of entries this
    /// firmware can read. Kept as a fact rather than an error: the restore
    /// carries on, and the operator is told the inventory was ignored.
    Unreadable,
}

impl NoteInventory {
    pub fn entries(&self) -> &[NoteInventoryEntry] {
        match self {
            NoteInventory::Entries(entries) => entries,
            NoteInventory::OverCap { .. } | NoteInventory::Unreadable => &[],
        }
    }
}

impl Serialize for NoteInventory {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            NoteInventory::Entries(entries) => entries.serialize(s),
            // Never produced by an export. A payload re-serialised after an
            // import (heartwoodd relays one) drops a field it could not read,
            // or did not keep, rather than passing on something else.
            NoteInventory::OverCap { .. } | NoteInventory::Unreadable => s.serialize_none(),
        }
    }
}

impl<'de> Deserialize<'de> for NoteInventory {
    /// Read the field once, an element at a time, keeping at most
    /// [`MAX_NOTE_INVENTORY`] entries. An element that is not an entry makes
    /// the whole field [`NoteInventory::Unreadable`], as it always has; it
    /// is still read to its end, so the document around it parses on. Only
    /// JSON that is not well formed is an error, and the whole document was
    /// malformed then anyway.
    ///
    /// Until 2026-12 this read the field as a `serde_json::Value` first,
    /// which costs memory out of all proportion to the input (a `0` is one
    /// byte of JSON and a whole `Value`), and a streamed import parses one
    /// record against a heap check of twice its length. The visitors here
    /// allocate nothing but the strings of the entries they keep. Not
    /// `#[serde(untagged)]` either: that pulls in serde's own buffered
    /// content type, about 5 KB of a Heltec image.
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(lenient::InventoryVisitor)
    }
}

/// Readers that accept any well-formed JSON and say what they found, for
/// the fields a backup reads leniently. None of them holds more than the
/// strings it is asked to keep.
mod lenient {
    use super::{NoteInventory, NoteInventoryEntry, MAX_NOTE_INVENTORY};
    use alloc::{borrow::ToOwned, string::String, vec::Vec};
    use core::fmt;
    use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

    /// One JSON value, as far as a lenient field cares.
    enum Loose {
        Text(String),
        Number(u64),
        Null,
        Other,
    }

    impl Loose {
        fn text(self) -> Option<String> {
            match self {
                Loose::Text(t) => Some(t),
                _ => None,
            }
        }
        fn number(&self) -> Option<u64> {
            match self {
                Loose::Number(n) => Some(*n),
                _ => None,
            }
        }
        fn count(&self) -> Option<u32> {
            self.number().and_then(|n| u32::try_from(n).ok())
        }
    }

    fn drain_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }

    fn drain_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(())
    }

    /// Every `visit_*` a JSON value can reach, each answering `other`
    /// except where the reader says otherwise.
    macro_rules! accept_anything {
        ($other:expr) => {
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok($other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok($other)
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok($other)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok($other)
            }
        };
    }

    struct LooseVisitor;

    impl<'de> Visitor<'de> for LooseVisitor {
        type Value = Loose;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E>(self, _: bool) -> Result<Loose, E> {
            Ok(Loose::Other)
        }
        fn visit_i64<E>(self, v: i64) -> Result<Loose, E> {
            Ok(u64::try_from(v).map_or(Loose::Other, Loose::Number))
        }
        fn visit_u64<E>(self, v: u64) -> Result<Loose, E> {
            Ok(Loose::Number(v))
        }
        fn visit_f64<E>(self, _: f64) -> Result<Loose, E> {
            Ok(Loose::Other)
        }
        fn visit_str<E>(self, v: &str) -> Result<Loose, E> {
            Ok(Loose::Text(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> Result<Loose, E> {
            Ok(Loose::Text(v))
        }
        fn visit_unit<E>(self) -> Result<Loose, E> {
            Ok(Loose::Null)
        }
        fn visit_none<E>(self) -> Result<Loose, E> {
            Ok(Loose::Null)
        }
        fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Loose, D::Error> {
            Loose::deserialize(d)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Loose, A::Error> {
            drain_seq(seq)?;
            Ok(Loose::Other)
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Loose, A::Error> {
            drain_map(map)?;
            Ok(Loose::Other)
        }
    }

    impl<'de> Deserialize<'de> for Loose {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(LooseVisitor)
        }
    }

    /// A [`NoteInventoryEntry`]'s field names; anything else is skipped, as
    /// the derived reader skipped it.
    enum Field {
        Id,
        Commitment,
        State,
        Amount,
        Host,
        KeyIndex,
        Created,
        Updated,
        Unknown,
    }

    struct FieldVisitor;

    impl<'de> Visitor<'de> for FieldVisitor {
        type Value = Field;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a field name")
        }
        fn visit_str<E>(self, v: &str) -> Result<Field, E> {
            Ok(match v {
                "id" => Field::Id,
                "commitment" => Field::Commitment,
                "state" => Field::State,
                "amount_msat" => Field::Amount,
                "host" => Field::Host,
                "key_index" => Field::KeyIndex,
                "created_at" => Field::Created,
                "updated_at" => Field::Updated,
                _ => Field::Unknown,
            })
        }
    }

    impl<'de> Deserialize<'de> for Field {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_identifier(FieldVisitor)
        }
    }

    /// One inventory element: `Some` when the reader before this one would
    /// have read it (every field present, each of its type; unknown fields
    /// skipped; `key_index` may be absent or null; a field given twice
    /// counts as its last value, as `serde_json::Value` kept it), else
    /// `None`.
    struct LooseEntry(Option<NoteInventoryEntry>);

    struct EntryVisitor;

    impl<'de> Visitor<'de> for EntryVisitor {
        type Value = LooseEntry;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an inventory entry")
        }
        accept_anything!(LooseEntry(None));
        fn visit_i64<E>(self, _: i64) -> Result<LooseEntry, E> {
            Ok(LooseEntry(None))
        }
        fn visit_u64<E>(self, _: u64) -> Result<LooseEntry, E> {
            Ok(LooseEntry(None))
        }
        fn visit_str<E>(self, _: &str) -> Result<LooseEntry, E> {
            Ok(LooseEntry(None))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<LooseEntry, A::Error> {
            let (mut id, mut commitment, mut state, mut host) = (None, None, None, None);
            let (mut amount, mut created, mut updated, mut key_index) = (None, None, None, None);
            while let Some(field) = map.next_key::<Field>()? {
                if matches!(field, Field::Unknown) {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
                let value: Loose = map.next_value()?;
                // `None` inside: present, but of the wrong type, which is
                // what made the typed reader fail.
                match field {
                    Field::Id => id = Some(value.text()),
                    Field::Commitment => commitment = Some(value.text()),
                    Field::State => state = Some(value.text()),
                    Field::Host => host = Some(value.text()),
                    Field::Amount => amount = Some(value.number()),
                    Field::Created => created = Some(value.count()),
                    Field::Updated => updated = Some(value.count()),
                    Field::KeyIndex => {
                        key_index = Some(match value {
                            Loose::Null => Some(None),
                            other => other.count().map(Some),
                        })
                    }
                    Field::Unknown => {}
                }
            }
            let entry = (|| {
                Some(NoteInventoryEntry {
                    id: id??,
                    commitment: commitment??,
                    state: state??,
                    amount_msat: amount??,
                    host: host??,
                    key_index: key_index.unwrap_or(Some(None))?,
                    created_at: created??,
                    updated_at: updated??,
                })
            })();
            Ok(LooseEntry(entry))
        }
    }

    impl<'de> Deserialize<'de> for LooseEntry {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(EntryVisitor)
        }
    }

    pub(super) struct InventoryVisitor;

    impl<'de> Visitor<'de> for InventoryVisitor {
        type Value = NoteInventory;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a note inventory")
        }
        fn visit_bool<E>(self, _: bool) -> Result<NoteInventory, E> {
            Ok(NoteInventory::Unreadable)
        }
        fn visit_i64<E>(self, _: i64) -> Result<NoteInventory, E> {
            Ok(NoteInventory::Unreadable)
        }
        fn visit_u64<E>(self, _: u64) -> Result<NoteInventory, E> {
            Ok(NoteInventory::Unreadable)
        }
        fn visit_f64<E>(self, _: f64) -> Result<NoteInventory, E> {
            Ok(NoteInventory::Unreadable)
        }
        fn visit_str<E>(self, _: &str) -> Result<NoteInventory, E> {
            Ok(NoteInventory::Unreadable)
        }
        fn visit_unit<E>(self) -> Result<NoteInventory, E> {
            Ok(NoteInventory::Unreadable)
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<NoteInventory, A::Error> {
            drain_map(map)?;
            Ok(NoteInventory::Unreadable)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<NoteInventory, A::Error> {
            let mut kept: Vec<NoteInventoryEntry> = Vec::new();
            let (mut carried, mut malformed, mut readable) = (0usize, 0usize, true);
            while let Some(LooseEntry(entry)) = seq.next_element()? {
                carried += 1;
                match entry {
                    Some(entry) if readable => {
                        malformed += usize::from(!entry.well_formed());
                        if kept.len() < MAX_NOTE_INVENTORY {
                            kept.push(entry);
                        }
                    }
                    Some(_) => {}
                    None => readable = false,
                }
            }
            Ok(if !readable {
                NoteInventory::Unreadable
            } else if carried > MAX_NOTE_INVENTORY {
                NoteInventory::OverCap { entries: carried, malformed }
            } else {
                NoteInventory::Entries(kept)
            })
        }
    }

    /// A [`super::BackupPersona`]'s field names; anything else is skipped.
    enum PersonaField {
        Purpose,
        Index,
        Name,
        Pubkey,
        Unknown,
    }

    struct PersonaFieldVisitor;

    impl<'de> Visitor<'de> for PersonaFieldVisitor {
        type Value = PersonaField;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a field name")
        }
        fn visit_str<E>(self, v: &str) -> Result<PersonaField, E> {
            Ok(match v {
                "purpose" => PersonaField::Purpose,
                "index" => PersonaField::Index,
                "name" => PersonaField::Name,
                "pubkey" => PersonaField::Pubkey,
                _ => PersonaField::Unknown,
            })
        }
    }

    impl<'de> Deserialize<'de> for PersonaField {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_identifier(PersonaFieldVisitor)
        }
    }

    /// One persona element: `Some` when it has a text `purpose` and
    /// `pubkey`, a u32 `index`, and a text `name` or none (absent or null);
    /// else `None`. Well-formedness is the list's next question.
    struct LoosePersona(Option<super::BackupPersona>);

    struct PersonaEntryVisitor;

    impl<'de> Visitor<'de> for PersonaEntryVisitor {
        type Value = LoosePersona;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a persona entry")
        }
        accept_anything!(LoosePersona(None));
        fn visit_i64<E>(self, _: i64) -> Result<LoosePersona, E> {
            Ok(LoosePersona(None))
        }
        fn visit_u64<E>(self, _: u64) -> Result<LoosePersona, E> {
            Ok(LoosePersona(None))
        }
        fn visit_str<E>(self, _: &str) -> Result<LoosePersona, E> {
            Ok(LoosePersona(None))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<LoosePersona, A::Error> {
            let (mut purpose, mut index, mut name, mut pubkey) = (None, None, None, None);
            while let Some(field) = map.next_key::<PersonaField>()? {
                if matches!(field, PersonaField::Unknown) {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
                let value: Loose = map.next_value()?;
                match field {
                    PersonaField::Purpose => purpose = Some(value.text()),
                    PersonaField::Pubkey => pubkey = Some(value.text()),
                    PersonaField::Index => index = Some(value.count()),
                    PersonaField::Name => {
                        name = Some(match value {
                            Loose::Null => Some(None),
                            other => other.text().map(Some),
                        })
                    }
                    PersonaField::Unknown => {}
                }
            }
            let entry = (|| {
                Some(super::BackupPersona {
                    purpose: purpose??,
                    index: index??,
                    name: name.unwrap_or(Some(None))?,
                    pubkey: pubkey??,
                })
            })();
            Ok(LoosePersona(entry))
        }
    }

    impl<'de> Deserialize<'de> for LoosePersona {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(PersonaEntryVisitor)
        }
    }

    /// The visitor behind [`super::PersonaList`]'s reader: a list of
    /// well-formed entries, at most [`super::MAX_BACKUP_PERSONAS`], kept;
    /// anything else read to its end and reported unreadable.
    pub(super) struct PersonaListVisitor;

    impl<'de> Visitor<'de> for PersonaListVisitor {
        type Value = super::PersonaList;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a persona list")
        }
        fn visit_bool<E>(self, _: bool) -> Result<super::PersonaList, E> {
            Ok(super::PersonaList::Unreadable)
        }
        fn visit_f64<E>(self, _: f64) -> Result<super::PersonaList, E> {
            Ok(super::PersonaList::Unreadable)
        }
        fn visit_unit<E>(self) -> Result<super::PersonaList, E> {
            Ok(super::PersonaList::Unreadable)
        }
        fn visit_i64<E>(self, _: i64) -> Result<super::PersonaList, E> {
            Ok(super::PersonaList::Unreadable)
        }
        fn visit_u64<E>(self, _: u64) -> Result<super::PersonaList, E> {
            Ok(super::PersonaList::Unreadable)
        }
        fn visit_str<E>(self, _: &str) -> Result<super::PersonaList, E> {
            Ok(super::PersonaList::Unreadable)
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<super::PersonaList, A::Error> {
            drain_map(map)?;
            Ok(super::PersonaList::Unreadable)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<super::PersonaList, A::Error> {
            let mut kept: Vec<super::BackupPersona> = Vec::new();
            let mut readable = true;
            while let Some(LoosePersona(entry)) = seq.next_element()? {
                match entry {
                    Some(entry) if readable && entry.well_formed() && kept.len() < super::MAX_BACKUP_PERSONAS => {
                        kept.push(entry)
                    }
                    _ => {
                        readable = false;
                        kept = Vec::new();
                    }
                }
            }
            Ok(if readable { super::PersonaList::Entries(kept) } else { super::PersonaList::Unreadable })
        }
    }

    /// The visitor behind [`super::lenient_count`].
    pub(super) struct CountVisitor;

    impl<'de> Visitor<'de> for CountVisitor {
        type Value = u32;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a count")
        }
        accept_anything!(0);
        fn visit_i64<E>(self, v: i64) -> Result<u32, E> {
            Ok(u32::try_from(v).unwrap_or(0))
        }
        fn visit_u64<E>(self, v: u64) -> Result<u32, E> {
            Ok(u32::try_from(v).unwrap_or(0))
        }
        fn visit_str<E>(self, _: &str) -> Result<u32, E> {
            Ok(0)
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<u32, A::Error> {
            drain_map(map)?;
            Ok(0)
        }
    }
}

/// What a restore may do with a carried inventory: look at it, and nothing
/// else.
///
/// This function takes no store, no storage and no secret, and returns
/// counts. That is the whole of the no-resurrection rule, stated as a
/// signature rather than as a convention: there is no path from a backup
/// file to a note, because nothing on the import side is handed anything it
/// could write a note with. A restored inventory line is a record of
/// something that was lost, and a lost bearer note stays lost. The
/// alternative is a second board believing in money the first one already
/// spent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InventoryReport {
    /// Entries carried in the file.
    pub entries: usize,
    /// Of those, how many failed the shape check.
    pub malformed: usize,
    /// True when the file carried more entries than any locker could hold.
    pub over_cap: bool,
    /// The field was present but in no shape this firmware reads, so it was
    /// ignored whole. The restore is unaffected either way.
    pub unreadable_field: bool,
    /// Notes the EXPORTING board could not read, as that board counted them
    /// (`note_inventory_unreadable`). Not a fault in this file: it is how
    /// many notes the inventory is known to be missing.
    pub unreadable_notes: u32,
}

/// Inspect (and thereby discard) the inventory on an imported backup.
pub fn inspect_imported_inventory(payload: &BackupPayload) -> InventoryReport {
    inspect_inventory(payload.note_inventory.as_ref(), payload.note_inventory_unreadable)
}

/// [`inspect_imported_inventory`] over the two fields themselves, as a
/// streamed import carries them (`I` and the header's count), so both paths
/// read an inventory through this one function.
pub fn inspect_inventory(inventory: Option<&NoteInventory>, unreadable_notes: u32) -> InventoryReport {
    let mut report = InventoryReport {
        unreadable_notes,
        ..InventoryReport::default()
    };
    match inventory {
        None => report,
        Some(NoteInventory::Unreadable) => {
            report.unreadable_field = true;
            report
        }
        Some(NoteInventory::Entries(entries)) => {
            report.entries = entries.len();
            report.malformed = entries.iter().filter(|e| !e.well_formed()).count();
            report.over_cap = entries.len() > MAX_NOTE_INVENTORY;
            report
        }
        Some(NoteInventory::OverCap { entries, malformed }) => {
            report.entries = *entries;
            report.malformed = *malformed;
            report.over_cap = true;
            report
        }
    }
}

/// Most personas a backup stream carries, summed over all its identities:
/// the largest board's registry (`persona_pack::MAX_CHUNKS` chunks of
/// `CHUNK_CAPACITY`). A board whose registry is smaller refuses what it
/// cannot hold as [`ImportRefusal::PersonaRoom`], not as malformed. A file
/// is read to the same bound per identity ([`PersonaList`]).
pub const MAX_BACKUP_PERSONAS: usize =
    crate::persona_pack::MAX_CHUNKS as usize * crate::persona_pack::CHUNK_CAPACITY;

/// One persona registry entry as a backup carries it (design 3.1): the
/// derivation input, the owner's label, and the pubkey as a check value.
/// No private key, no board-local master slot (an entry belongs to the
/// identity it is listed under), no position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupPersona {
    /// The derivation purpose: `nostr:persona:<name>` for
    /// `heartwood_derive_persona`, any purpose for `heartwood_derive`.
    pub purpose: String,
    pub index: u32,
    /// The label, when the entry has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// 64 lowercase hex: the x-only key `(purpose, index)` derives to.
    pub pubkey: String,
}

impl BackupPersona {
    /// What a board's registry can hold and a restore can check: a purpose
    /// `derive` accepts, at most `persona_pack::MAX_PURPOSE_LEN` bytes; a
    /// label of 1 to `MAX_NAME_LEN` bytes, or none; a pubkey of 64
    /// lowercase hex digits. The stream's reader applies the same bounds.
    pub fn well_formed(&self) -> bool {
        exportable_persona(&self.purpose, self.name.as_deref()) && lower_hex_key(&self.pubkey).is_some()
    }
}

/// Whether a registry entry's purpose and label are ones a restore takes
/// back ([`BackupPersona::well_formed`] less the key, which a registry entry
/// holds as bytes). An export writes no other: an entry registered before
/// purposes were validated (2026-04-10) would make every version 2 export
/// of that board refuse to import, so it is counted unreadable instead.
pub fn exportable_persona(purpose: &str, name: Option<&str>) -> bool {
    purpose.len() <= crate::persona_pack::MAX_PURPOSE_LEN
        && crate::validate::validate_purpose(purpose).is_ok()
        && name.is_none_or(|n| !n.is_empty() && n.len() <= crate::persona_pack::MAX_NAME_LEN)
}

/// 64 lowercase hex digits as their 32 bytes, else `None`.
pub(crate) fn lower_hex_key(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 || !b.iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)) {
        return None;
    }
    let nibble = |c: u8| if c.is_ascii_digit() { c - b'0' } else { c - b'a' + 10 };
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks_exact(2).enumerate() {
        out[i] = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Some(out)
}

/// An identity's carried personas as a host reads them from a file:
/// leniently, as the note inventory is read, because personas must never
/// cost an owner their pairings. A list in a shape this reader cannot take,
/// longer than [`MAX_BACKUP_PERSONAS`], or holding an entry that is not
/// [`BackupPersona::well_formed`], is [`PersonaList::Unreadable`]: the host
/// restores the pairings and says the personas were not restored. The board
/// never reads this: it reads the stream's `P` records, strictly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonaList {
    Entries(Vec<BackupPersona>),
    Unreadable,
}

impl PersonaList {
    pub fn entries(&self) -> &[BackupPersona] {
        match self {
            PersonaList::Entries(entries) => entries,
            PersonaList::Unreadable => &[],
        }
    }
}

impl Serialize for PersonaList {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            PersonaList::Entries(entries) => entries.serialize(s),
            // As the inventory: a payload re-serialised after a read drops
            // what it could not read rather than passing on something else.
            PersonaList::Unreadable => s.serialize_none(),
        }
    }
}

impl<'de> Deserialize<'de> for PersonaList {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(lenient::PersonaListVisitor)
    }
}

/// A master's metadata and connection slots for backup purposes.
/// Does NOT contain the master secret -- only enough to match
/// against a re-provisioned master by pubkey.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupMaster {
    pub slot: u8,
    pub label: String,
    /// Provisioning mode (0=Bunker, 1=TreeMnemonic, 2=TreeNsec).
    pub mode: u8,
    /// 0 for direct/raw keys; 1 for the frozen nsec-tree v1 derivation.
    /// Missing on historical backup JSON and therefore defaults to unknown/0.
    #[serde(default)]
    pub derivation_version: u8,
    /// Hex-encoded x-only public key (64 chars).
    pub pubkey: String,
    /// Read by [`capped_slots`]: at most a board's table, however many the
    /// file holds.
    #[serde(deserialize_with = "capped_slots")]
    pub connection_slots: Vec<ConnectSlot>,
    /// The identity's persona registry entries (a backup taken over stream
    /// version 2 always carries the list, empty or not); `None` when the
    /// backup was made without it (every file before it, a one-frame or v1
    /// export, Soft mode). Read leniently ([`PersonaList`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personas: Option<PersonaList>,
}

/// The error [`capped_slots`] raises for an identity with more pairings
/// than a board holds. [`stage_one_frame_import`] answers it
/// [`ImportRefusal::TooManySlots`], the code it had when the count was
/// checked after the parse.
pub(crate) const TOO_MANY_SLOTS: &str = "too many pairings for one identity";

/// One identity's pairings as a file carries them, keeping no more than
/// `MAX_CONNECT_SLOTS`. Every pairing is still read whole, so a file whose
/// pairings do not parse is malformed as before; past the cap each is read
/// and wiped rather than kept, and the list is refused [`TOO_MANY_SLOTS`]
/// at its end. Kept in a [`StagedSlots`] while it is read, so a list
/// refused part way has its secrets wiped. Until 2026-12 the whole list was
/// kept and counted afterwards: a 32 KB file of 307 minimal pairings asked
/// for 172 KB in one allocation (64-bit host).
fn capped_slots<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ConnectSlot>, D::Error> {
    struct Capped;
    impl<'de> serde::de::Visitor<'de> for Capped {
        type Value = Vec<ConnectSlot>;
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a list of pairings")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let cap = usize::from(crate::policy::MAX_CONNECT_SLOTS);
            let mut kept = StagedSlots::default();
            let mut over = false;
            while let Some(mut slot) = seq.next_element::<ConnectSlot>()? {
                if kept.len() < cap {
                    kept.push(slot);
                } else {
                    zeroize::Zeroize::zeroize(&mut slot.secret);
                    over = true;
                }
            }
            if over {
                return Err(serde::de::Error::custom(TOO_MANY_SLOTS));
            }
            Ok(kept.into_vec())
        }
    }
    d.deserialize_seq(Capped)
}

/// Most identities a backup file is read with: four times a board's eight,
/// the slack every bounded list here has. A board holds eight; past this a
/// file is malformed.
pub const MAX_BACKUP_IDENTITIES: usize = crate::slot_codec::READ_SLACK * 8;

fn capped_masters<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<BackupMaster>, D::Error> {
    crate::slot_codec::bounded(d, MAX_BACKUP_IDENTITIES, "too many identities")
}

/// The complete backup payload (plaintext, before encryption).
///
/// SECURITY: this struct contains the bridge secret in plaintext. Callers
/// MUST encrypt it (the Argon2id + XChaCha20-Poly1305 backup envelope) before
/// serialising — nothing in the type system enforces encrypt-before-serialise,
/// so every new consumer is responsible for upholding it. It must only exist
/// in memory or inside an encrypted backup envelope. Never serialise to disk,
/// logs, or the wire without encrypting first.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPayload {
    /// Unix timestamp (seconds) when the backup was created.
    pub created_at: u64,
    /// Hex-encoded SHA-256 of the bridge secret -- non-secret device fingerprint.
    pub device_id: String,
    #[serde(deserialize_with = "capped_masters")]
    pub masters: Vec<BackupMaster>,
    /// Hex-encoded bridge secret (64 chars). Included so the Pi-ESP32 link
    /// can be restored without re-pairing. Encrypted at rest in the backup envelope.
    pub bridge_secret: String,
    /// A non-spendable record of the bearer notes held when the backup was
    /// taken (#86). Notes themselves are NOT here and never will be: this
    /// says what was lost, it cannot restore it. See [`NoteInventoryEntry`].
    ///
    /// `None` on backups written before the field existed, and on a Soft-mode
    /// backup, which has no locker. Hence `Option` rather than an empty
    /// vector, which would claim "this device held no notes".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note_inventory: Option<NoteInventory>,
    /// How many notes the exporting board held but could NOT read, and so
    /// could not inventory: records still sealed under an at-rest key that
    /// boot was never given, or a locker whose index would not load.
    ///
    /// This travels in the FILE and not only in a log, because otherwise an
    /// export taken on a locked board carries an empty inventory that is
    /// byte-identical to one taken on an empty locker. The whole point of
    /// #86 is that a loss is legible, and "I cannot see N of them" is a
    /// different statement from "there were none". Zero is omitted, so the
    /// common case adds nothing to the file.
    #[serde(
        default,
        skip_serializing_if = "is_zero",
        deserialize_with = "lenient_count"
    )]
    pub note_inventory_unreadable: u32,
    /// Persona registry entries the exporting board holds but could not put
    /// in this file (a chunk it could not read, an entry whose identity is
    /// not loaded): the stored count less the entries exported. As
    /// `note_inventory_unreadable`, so a file from a board with a damaged
    /// registry does not read as complete. Zero is omitted.
    #[serde(
        default,
        skip_serializing_if = "is_zero",
        deserialize_with = "lenient_count"
    )]
    pub persona_registry_unreadable: u32,
}

impl BackupPayload {
    /// The payload as a host sends it to a board that cannot restore the
    /// registry (no `backup_personas_v1`): every `personas` list and the
    /// unreadable count dropped, so a one-frame import (0x52) or a version 1
    /// stream carries exactly what it did before personas existed. Returns
    /// how many readable personas were left out, for the host to say so.
    pub fn without_personas(&self) -> (BackupPayload, usize) {
        let mut out = self.clone();
        let mut dropped = 0;
        for master in &mut out.masters {
            dropped += master.personas.take().map_or(0, |list| list.entries().len());
        }
        out.persona_registry_unreadable = 0;
        (out, dropped)
    }
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Bytes an export leaves free in its frame for what a host changes before
/// it sends the file back as an import (one frame, 0x52, the same limit).
/// heartwoodd stamps `created_at`, which the board writes as `0`: ten digits
/// today, at most twenty for any `u64`, so 19 bytes at worst. The rest is
/// slack, pinned by `an_export_that_fits_still_fits_once_heartwoodd_stamps_it`.
pub const EXPORT_IMPORT_MARGIN: usize = 64;

/// Whether a backup export's JSON fits the one USB frame (0x51) it travels
/// in, with [`EXPORT_IMPORT_MARGIN`] to spare, so an export that is sent can
/// always be imported again. Every master's pairings share that frame, so a
/// board can hold more than it can export: a full table of 32 typical
/// pairings on one master fits, but only about 36 spread over three masters
/// (`firmware_policy_host_tests` measures both), and the firmware refuses a
/// larger export with [`EXPORT_TOO_LARGE`], before its card, rather than
/// sending nothing.
pub fn export_fits_one_frame(json_len: usize) -> bool {
    json_len.saturating_add(EXPORT_IMPORT_MARGIN) <= crate::types::MAX_PAYLOAD_SIZE
}


/// One master of an export, borrowing its pairing table rather than cloning
/// it, as `BackupMaster` would.
pub struct ExportMaster<'a> {
    pub slot: u8,
    pub label: &'a str,
    pub mode: u8,
    pub derivation_version: u8,
    /// Hex x-only public key.
    pub pubkey: &'a str,
    /// The table as the engine holds it; owner names are stripped as each
    /// slot is written (`owner_pairing::strip_owner_names`, spec 5.2), as
    /// `PolicyEngine::exported_slots` strips them.
    pub table: &'a [ConnectSlot],
    /// The identity's persona registry entries, written as `P` records by a
    /// stream version 2 export only. The one-frame JSON never writes them.
    pub personas: &'a [ExportPersona<'a>],
}

/// One persona registry entry of an export, borrowing the in-RAM registry.
#[derive(Clone, Copy, Debug)]
pub struct ExportPersona<'a> {
    pub purpose: &'a str,
    pub index: u32,
    pub name: Option<&'a str>,
    pub pubkey: [u8; 32],
}

/// A backup export as the firmware writes it: the JSON of the
/// [`BackupPayload`] `handle_export` used to build (`created_at` 0, the
/// inventory always present), byte for byte, without a copy of any table
/// (`the_export_view_writes_the_payload_byte_for_byte`).
///
/// `redacted` writes every slot secret as 64 zeros, the hex length of every
/// secret, so a count taken before the card holds no copy of one; pass a
/// placeholder of the right length for the bridge secret and its
/// fingerprint too, and [`export_len`] is the export's length to the byte.
#[derive(Clone, Copy)]
pub struct ExportView<'a> {
    pub device_id: &'a str,
    pub masters: &'a [ExportMaster<'a>],
    pub bridge_secret: &'a str,
    pub note_inventory: &'a [NoteInventoryEntry],
    pub note_inventory_unreadable: u32,
    pub redacted: bool,
    /// The record stream version this view is written as
    /// (`backup_stream::STREAM_VERSION` or `STREAM_VERSION_PERSONAS`): only
    /// version 2 writes the masters' personas and `personas_unreadable`.
    /// The one-frame JSON ignores it, and is the same bytes either way.
    pub stream_version: u8,
    /// Registry entries the board could not export (version 2's header).
    pub personas_unreadable: u32,
}

struct ExportTable<'a> {
    table: &'a [ConnectSlot],
    redacted: bool,
}

impl Serialize for ExportTable<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(self.table.len()))?;
        for slot in self.table {
            seq.serialize_element(&ExportSlot { slot, redacted: self.redacted })?;
        }
        seq.end()
    }
}

/// One slot as an export writes it: owner names stripped, the secret zeroed
/// when redacted. The one-frame export's table and the record stream's `S`
/// records both write a slot through this, so a streamed slot is the same
/// bytes as the slot in a v1 file.
pub(crate) struct ExportSlot<'a> {
    pub(crate) slot: &'a ConnectSlot,
    pub(crate) redacted: bool,
}

impl Serialize for ExportSlot<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let slot = self.slot;
        let owner_names = slot
            .allowed_methods
            .iter()
            .any(|m| m == crate::owner_pairing::OWNER_MARK || m == crate::owner_pairing::BUNDLE_METHOD);
        if !owner_names && !self.redacted {
            return slot.serialize(s);
        }
        // One slot's copy at a time, its secret zeroed when redacted and
        // in any case before it is dropped.
        let mut copy = slot.clone();
        if self.redacted {
            copy.secret = [0; 32];
        }
        crate::owner_pairing::strip_owner_names(&mut copy.allowed_methods);
        let written = copy.serialize(s);
        zeroize::Zeroize::zeroize(&mut copy.secret);
        written
    }
}

struct ExportMasterView<'a>(&'a ExportMaster<'a>, bool);

impl Serialize for ExportMasterView<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let m = self.0;
        let mut st = s.serialize_struct("BackupMaster", 6)?;
        st.serialize_field("slot", &m.slot)?;
        st.serialize_field("label", m.label)?;
        st.serialize_field("mode", &m.mode)?;
        st.serialize_field("derivation_version", &m.derivation_version)?;
        st.serialize_field("pubkey", m.pubkey)?;
        st.serialize_field("connection_slots", &ExportTable { table: m.table, redacted: self.1 })?;
        st.end()
    }
}

struct ExportMasters<'a>(&'a [ExportMaster<'a>], bool);

impl Serialize for ExportMasters<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|m| ExportMasterView(m, self.1)))
    }
}

impl Serialize for ExportView<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("BackupPayload", 6)?;
        st.serialize_field("created_at", &0u64)?;
        st.serialize_field("device_id", self.device_id)?;
        st.serialize_field("masters", &ExportMasters(self.masters, self.redacted))?;
        st.serialize_field("bridge_secret", self.bridge_secret)?;
        st.serialize_field("note_inventory", self.note_inventory)?;
        if self.note_inventory_unreadable != 0 {
            st.serialize_field("note_inventory_unreadable", &self.note_inventory_unreadable)?;
        }
        st.end()
    }
}

/// The length of `view`'s JSON, without writing it whole: the view with
/// every table empty, then each slot alone, in a scratch buffer a slot long.
/// Through `serde_json`'s `Vec<u8>` writer, the one the export itself and
/// the rest of the firmware write through, so the count adds no second copy
/// of the slot serialiser to the image (a counting writer of its own cost
/// several KB). The board refuses an export one frame cannot carry by this
/// count, before its card: at the family target (three identities, 50
/// persona-bound apps, 53 KB) it peaks at a few KB
/// (`tests/backup_export_memory.rs`), where building the JSON took 130 KB.
///
/// Exact while the export could still fit one frame. Once it certainly
/// cannot, the count stops and answers a lower bound past the frame: before
/// each slot it adds [`crate::policy::slot_json_floor`], the label and the
/// method names the export writes at their escaped length, and stops there
/// if the frame is already passed. So a stored label of any length or
/// content (older firmware and restores left them uncapped; a control byte
/// is six bytes once escaped) is never written into the scratch buffer
/// unless the export could still fit, and the buffer never outgrows the
/// frame by more than a slot's bounded fields.
#[cfg(any(test, feature = "std"))]
pub fn export_len(view: &ExportView<'_>) -> Result<usize, ExportEncodeError> {
    let empty: Vec<ExportMaster<'_>> = view
        .masters
        .iter()
        .map(|m| ExportMaster {
            slot: m.slot,
            label: m.label,
            mode: m.mode,
            derivation_version: m.derivation_version,
            pubkey: m.pubkey,
            table: &[],
            personas: &[],
        })
        .collect();
    let mut scratch: Vec<u8> = Vec::new();
    let base = ExportView { masters: &empty, ..*view };
    serde_json::to_writer(&mut scratch, &base).map_err(|_| ExportEncodeError::Encode)?;
    let mut len = scratch.len();
    for m in view.masters {
        for (n, slot) in m.table.iter().enumerate() {
            let written = crate::policy::slot_json_floor(
                slot,
                &[crate::owner_pairing::OWNER_MARK, crate::owner_pairing::BUNDLE_METHOD],
            );
            let floor = len.saturating_add(written).saturating_add(usize::from(n > 0));
            if floor > crate::types::MAX_PAYLOAD_SIZE {
                zeroize::Zeroize::zeroize(&mut scratch);
                return Ok(floor);
            }
            scratch.clear();
            let one = ExportTable { table: core::slice::from_ref(slot), redacted: view.redacted };
            serde_json::to_writer(&mut scratch, &one).map_err(|_| ExportEncodeError::Encode)?;
            // `[slot]`: the slot, and a comma before every one but the first.
            len += scratch.len() - 2 + usize::from(n > 0);
        }
    }
    zeroize::Zeroize::zeroize(&mut scratch);
    Ok(len)
}

/// Why [`encode_export`] wrote nothing.
#[cfg(any(test, feature = "std"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportEncodeError {
    /// Over one frame with the margin ([`export_fits_one_frame`]).
    TooLarge,
    /// No block for the export and its frame.
    LowMemory,
    /// `serde_json` refused (it does not, for these types).
    Encode,
}

/// The export's JSON in one buffer reserved fallibly at its counted length
/// plus the frame's overhead, so `write_owned_frame` frames it in place: the
/// only allocation of any size an export makes after the hold. `counted` is
/// what [`export_len`] said of the redacted view before the card.
#[cfg(any(test, feature = "std"))]
pub fn encode_export(view: &ExportView<'_>, counted: usize) -> Result<alloc::string::String, ExportEncodeError> {
    if !export_fits_one_frame(counted) {
        return Err(ExportEncodeError::TooLarge);
    }
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(counted + crate::types::FRAME_OVERHEAD)
        .map_err(|_| ExportEncodeError::LowMemory)?;
    serde_json::to_writer(&mut out, view).map_err(|_| ExportEncodeError::Encode)?;
    if !export_fits_one_frame(out.len()) {
        zeroize::Zeroize::zeroize(&mut out);
        return Err(ExportEncodeError::TooLarge);
    }
    alloc::string::String::from_utf8(out).map_err(|_| ExportEncodeError::Encode)
}

/// The NACK reason for an export over one frame.
pub const EXPORT_TOO_LARGE: &[u8] = b"backup too large for one frame";

/// Why a restore was refused: the byte after the 0x00 of a refused
/// BACKUP_IMPORT_RESPONSE. Firmware before this sent the 0x00 alone, so a
/// host reading a one-byte refusal knows only that it failed.
///
/// Before these, every refusal read as "confirm the prompt", including a
/// restore the owner had approved that then ran out of storage (the
/// 2026-09-24 rehearsal onto a T-Display). The codes are wire format: never
/// renumber one, only add.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ImportRefusal {
    /// The payload is not a backup this firmware can read.
    Malformed = 1,
    /// No app slots and no bridge secret: nothing to do.
    NothingToRestore = 2,
    /// One identity carries more slots than a board holds.
    TooManySlots = 3,
    /// A slot fails the policy checks every signed-in path applies.
    InvalidSlot = 4,
    /// The same identity appears twice.
    DuplicateIdentity = 5,
    /// None of the backup's identities is provisioned on this board.
    NoMatchingIdentity = 6,
    /// The owner declined, or let the card time out.
    Declined = 7,
    /// Writing the pairings failed (in practice: storage full) and the board
    /// is back exactly as it was.
    StorageFailed = 8,
    /// Writing failed and the board is not exactly as it was: putting the
    /// old pairings or the persona registry's count back could not be
    /// verified, or the count is back but restored entries stayed on flash
    /// past it (`restore_answer`; a later restore of the same backup
    /// rewrites them identically and goes through, any other persona
    /// restore is refused code 13 until ordinary adds grow over them).
    StorageFault = 9,
    /// A streamed restore (frames 0x6B to 0x6E) did not arrive whole: the
    /// records, bytes or SHA-256 differ from what BEGIN declared, or COMMIT
    /// came before the last record. Nothing was changed.
    TransferIncomplete = 10,
    /// The board could not hold the staged restore. Nothing was changed.
    LowMemory = 11,
    /// A carried persona does not re-derive to its pubkey under the board's
    /// identity (re-provisioned in another mode, the identity locked, or the
    /// file is wrong). Checked after the RESTORE card's hold, before
    /// anything is written (owner, 2026-12-04: a check before the card
    /// answered "is this key this identity's persona?" with no press);
    /// nothing was changed. A host offers the restore without personas.
    PersonaMismatch = 12,
    /// The registry (its cap or the flash) cannot take the personas the
    /// restore adds, or holds data past its count that a restore would
    /// start afresh and not rewrite identically (it needs repair; the bytes
    /// are kept for a raw-dump recovery; entries that are exactly a prefix
    /// of what the restore writes there, as a cut try of the same backup
    /// leaves, are not refused), or waits for a restart (a restore's count
    /// could not be read back). Refused before the card; nothing was
    /// changed. What it reveals: counts, which keys the board serves, and
    /// whether plaintext entries stored past the count equal what the host
    /// sent, all readable from flash by anyone with USB access (design 7.9
    /// item 15); nothing is derived. A host offers the restore without
    /// personas, so a backup from a larger board still restores its pairings.
    PersonaRoom = 13,
}

impl ImportRefusal {
    /// The whole BACKUP_IMPORT_RESPONSE payload for this refusal.
    pub fn response(self) -> [u8; 2] {
        [0x00, self as u8]
    }
}

/// How the pairing tables ended in a restore's hold (firmware
/// `restore_staged`, from `PolicyEngine::apply_backup_restore`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreTables {
    /// Saved, or none to write.
    Applied,
    /// Never run: the persona registry failed before its commit.
    NotRun,
    /// A save failed and every table is back, verified.
    RolledBack,
    /// A save failed and the tables' rollback could not be verified.
    Unverified,
}

/// The persona registry count as read back from flash after a restore's
/// registry write and any rollback (firmware `personas::restore_with`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryCount {
    /// The count before the restore. On a board that had no `pcnt`, that
    /// is `pcnt` absent or `pcnt` = 0 (which reads the same): a restore
    /// writes 0 first there, and its rollback leaves that 0.
    Base,
    /// The count with every addition: the registry is new.
    Total,
    /// Neither, or unreadable. Flash may hold the new total, which the
    /// board does not serve, so persona restores wait for a restart
    /// ([`RegistryEnd::wait_for_restart`]).
    Unknown,
}

/// What a restore left in the persona registry, read from flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryEnd {
    pub count: RegistryCount,
    /// Entries this restore wrote that a failed rollback left in a chunk
    /// wholly past the count, beyond what that chunk held before the
    /// restore. Never loaded; a retry of the same backup rewrites them
    /// identically, but any other persona restore is refused code 13 until
    /// ordinary adds grow over them.
    pub left_behind: bool,
}

impl RegistryEnd {
    /// Nothing written, or everything undone.
    pub const UNCHANGED: RegistryEnd = RegistryEnd { count: RegistryCount::Base, left_behind: false };
    /// Every addition committed.
    pub const NEW: RegistryEnd = RegistryEnd { count: RegistryCount::Total, left_behind: false };

    /// The registry is as it was before the restore, chunks included.
    pub fn unchanged(&self) -> bool {
        *self == Self::UNCHANGED
    }

    /// Whether persona restores must wait for a restart (firmware
    /// `personas::RESTORE_RESTART_FIRST`, code 13 before the card): the
    /// count could not be read as base or total, so flash may hold the
    /// additions under a count RAM does not serve, and a retry would plan
    /// and write them again. A restore without personas is not held.
    pub fn wait_for_restart(&self) -> bool {
        self.count == RegistryCount::Unknown
    }
}

/// A restore's answer and whether the restored personas are served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreAnswer {
    /// `None`: restored. Code 8 only when the board is exactly as it was
    /// (tables back or never written, the count back, nothing left past
    /// it); every other failure is code 9, whose words do not claim
    /// nothing changed.
    pub refusal: Option<ImportRefusal>,
    /// Join the additions to `loaded_personas`: exactly when the count on
    /// flash is the new total, whatever the outcome (a count that could not
    /// be put back serves what flash holds, so a retry before a reboot
    /// cannot add them twice).
    pub registry_new: bool,
}

/// The answer to a restore's hold, from how its tables ended and what the
/// registry holds on flash afterwards. Pure: the firmware glue only reads
/// the flash and draws the screen.
pub fn restore_answer(tables: RestoreTables, registry: RegistryEnd) -> RestoreAnswer {
    let registry_new = registry.count == RegistryCount::Total;
    let refusal = match tables {
        RestoreTables::Applied if registry_new => None,
        RestoreTables::NotRun | RestoreTables::RolledBack if registry.unchanged() => Some(ImportRefusal::StorageFailed),
        _ => Some(ImportRefusal::StorageFault),
    };
    RestoreAnswer { refusal, registry_new }
}

/// Which registry entries an export carries, by position: each of
/// `entries` (identity slot, key, whether [`exportable_persona`] passes it)
/// whose identity is in `loaded`, that is exportable, and whose key no
/// earlier carried entry has. A key stored twice (a derive while a
/// restore's count could not be read back stored one, before
/// `personas::REGISTRY_NEEDS_RESTART` held derives) is carried once, since
/// an import refuses a stream with a key twice (code 1); nothing is lost,
/// the copies being one key. A file already written with a key twice still
/// refuses: import stays strict.
pub fn export_selection(entries: &[(u8, [u8; 32], bool)], loaded: &[u8]) -> Vec<bool> {
    let mut carried = Vec::with_capacity(entries.len());
    for (i, (slot, key, exportable)) in entries.iter().enumerate() {
        let first = !entries[..i].iter().zip(&carried).any(|((_, k, _), took)| *took && k == key);
        carried.push(*exportable && loaded.contains(slot) && first);
    }
    carried
}

/// The board's screen for a restore that failed after the hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreFailureScreen {
    /// Code 8: the board is exactly as it was, and a retry of the same
    /// backup can be tried now.
    StorageError,
    /// Code 9, ending (b): the count is back and the tables are back or
    /// never written, but entries this restore wrote stay past the count.
    /// They are exactly a prefix of what the same backup writes there, so
    /// retrying it clears them (firmware `personas::past_count_check`).
    RetryRestore,
    /// Ending (a) or (b) when a key the retry must write cannot be written
    /// again until a restart (a failed write over one NVS chunk blocks its
    /// key, `nvs_budget::FailedWrites`), or the registry is held: a retry
    /// before then fails the same way, after it the same retry can succeed
    /// (and, after (b), clears the entries). Code 8 or 9 stays on the wire.
    RestartThenRetry,
    /// Every other code 9: the count not back or unreadable, or tables
    /// that could not be put back.
    StorageFault,
}

/// Which screen a failed restore shows, from the same two inputs as
/// [`restore_answer`] and whether a retry of the same backup must wait for
/// a restart (`retry_blocked`: firmware `personas::retry_needs_restart`, a
/// key the retry writes blocked this boot or the registry held); `None`
/// when it was restored.
pub fn restore_failure_screen(tables: RestoreTables, registry: RegistryEnd, retry_blocked: bool) -> Option<RestoreFailureScreen> {
    let leftovers_only = registry == RegistryEnd { count: RegistryCount::Base, left_behind: true };
    match restore_answer(tables, registry).refusal {
        None => None,
        Some(ImportRefusal::StorageFailed) => {
            Some(if retry_blocked { RestoreFailureScreen::RestartThenRetry } else { RestoreFailureScreen::StorageError })
        }
        Some(_) if leftovers_only && matches!(tables, RestoreTables::NotRun | RestoreTables::RolledBack) => {
            Some(if retry_blocked { RestoreFailureScreen::RestartThenRetry } else { RestoreFailureScreen::RetryRestore })
        }
        Some(_) => Some(RestoreFailureScreen::StorageFault),
    }
}

/// A restore as the board holds it between receiving it and the hold, from
/// either path: the one-frame import (0x52, [`stage_one_frame_import`]) or
/// the record stream (0x6B to 0x6E, `backup_stream::ImportStager`). Every
/// slot in it has already passed [`admit_imported_slot`], and every master
/// [`check_imported_slot_count`]; [`plan_restore`] runs the rest of today's
/// checks on it, the same code for both paths. Nothing in it has touched
/// storage.
#[derive(Debug)]
pub struct StagedImport {
    pub masters: Vec<StagedMaster>,
    /// Hex as the file carried it (empty when it carried none). Installed
    /// only under its own card, after the restore.
    pub bridge_secret: zeroize::Zeroizing<String>,
    /// Slots whose signing grant or `sign_event` the sanitiser stripped.
    pub signing_stripped: usize,
    /// What the carried note inventory looked like. Never acted on.
    pub inventory: InventoryReport,
    /// The exporting board's unreadable registry entries (stream version 2's
    /// header), for the log. Always 0 from a one-frame import.
    pub personas_unreadable: u32,
}

/// One identity of a staged restore: the backup's master slot (for the log),
/// its public key as the file wrote it, its sanitised pairings, and its
/// persona registry entries (only a version 2 stream carries any).
#[derive(Debug)]
pub struct StagedMaster {
    pub slot: u8,
    pub pubkey: String,
    pub connection_slots: StagedSlots,
    pub personas: Vec<StagedPersona>,
}

/// One persona registry entry as a restore stages it, from a `P` record:
/// read to the registry's bounds, the pubkey decoded. Nothing secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedPersona {
    pub purpose: String,
    pub index: u32,
    pub name: Option<String>,
    pub pubkey: [u8; 32],
}

/// Heap one staged persona holds besides its two strings: its place in the
/// identity's list (reserved at the declared count) and an allowance for
/// the allocator's header on each string's block. The strings are at most
/// their bytes in the record; BEGIN's admission prices the whole
/// ([`crate::backup_stream::STAGED_PERSONA_EXTRA`]).
pub const STAGED_PERSONA_BASE: usize = core::mem::size_of::<StagedPersona>() + 2 * STAGED_BLOCK_HEADER;

/// Bytes allowed per heap block for the allocator's own header (ESP-IDF's
/// multi-heap adds one to every block; a host allocator rounds up).
pub const STAGED_BLOCK_HEADER: usize = 16;

/// One identity's pairings while a restore holds them, from staging to the
/// moment the engine takes them ([`StagedSlots::into_vec`]): dropped any
/// other way (the session expires or ends, a check refuses, the card is
/// declined), every pairing's secret is wiped first. `ConnectSlot` itself
/// has no `Drop`, which would reach every table on the board.
#[derive(Debug, Clone, Default)]
pub struct StagedSlots(Vec<ConnectSlot>);

impl StagedSlots {
    pub fn new(slots: Vec<ConnectSlot>) -> Self {
        StagedSlots(slots)
    }

    /// The pairings, for the engine to install. Nothing is wiped: they are
    /// the board's pairings from here on.
    pub fn into_vec(mut self) -> Vec<ConnectSlot> {
        core::mem::take(&mut self.0)
    }
}

impl core::ops::Deref for StagedSlots {
    type Target = Vec<ConnectSlot>;
    fn deref(&self) -> &Vec<ConnectSlot> {
        &self.0
    }
}

impl core::ops::DerefMut for StagedSlots {
    fn deref_mut(&mut self) -> &mut Vec<ConnectSlot> {
        &mut self.0
    }
}

impl Drop for StagedSlots {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for slot in self.0.iter_mut() {
            slot.secret.zeroize();
        }
    }
}

/// A backup's `bridge_secret` as a restore may write it: 64 hex digits, 32
/// bytes, as every export writes it. Anything else is treated as no secret
/// at all ([`plan_restore`]); the firmware decodes the secret it installs
/// through this same function.
pub fn bridge_secret_bytes(hex: &str) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    use zeroize::Zeroize;
    if hex.len() != 64 {
        return None;
    }
    let mut decoded = crate::hex::hex_decode(hex).ok()?;
    let secret = <[u8; 32]>::try_from(decoded.as_slice()).ok().map(zeroize::Zeroizing::new);
    decoded.zeroize();
    secret
}

/// More pairings for one identity than a board holds is refused whole
/// ([`ImportRefusal::TooManySlots`]), before any of them is looked at.
pub fn check_imported_slot_count(slots: usize) -> Result<(), ImportRefusal> {
    if slots > crate::policy::MAX_CONNECT_SLOTS as usize {
        Err(ImportRefusal::TooManySlots)
    } else {
        Ok(())
    }
}

/// One restored pairing through the validator every signed-in path applies
/// (`policy::sanitise_imported_slot`: signing and kind ceilings stripped,
/// the method ceiling re-validated). True when it carried a signing grant.
pub fn admit_imported_slot(slot: &mut ConnectSlot) -> Result<bool, ImportRefusal> {
    crate::policy::sanitise_imported_slot(slot).map_err(|_| ImportRefusal::InvalidSlot)
}

/// The one-frame import (0x52) as far as the hold: parse the plaintext, read
/// the inventory, refuse a backup with nothing in it, then check and
/// sanitise every identity's pairings in file order. The checks and their
/// order are the ones `handle_import` ran before the record stream.
pub fn stage_one_frame_import(bytes: &[u8]) -> Result<StagedImport, ImportRefusal> {
    let backup: OneFramePayload = serde_json::from_slice(bytes).map_err(|e| {
        if alloc::string::ToString::to_string(&e).starts_with(TOO_MANY_SLOTS) {
            ImportRefusal::TooManySlots
        } else {
            ImportRefusal::Malformed
        }
    })?;
    let inventory = inspect_inventory(backup.note_inventory.as_ref(), backup.note_inventory_unreadable);
    // Every secret goes under a wiping owner before the first check, so a
    // refusal below drops nothing in the clear.
    let OneFramePayload { masters: file_masters, bridge_secret, .. } = backup;
    let bridge_secret = zeroize::Zeroizing::new(bridge_secret);
    let mut masters: Vec<StagedMaster> = file_masters
        .into_iter()
        .map(|bm| StagedMaster {
            slot: bm.slot,
            pubkey: bm.pubkey,
            connection_slots: StagedSlots::new(bm.connection_slots),
            personas: Vec::new(),
        })
        .collect();
    let total_slots: usize = masters.iter().map(|m| m.connection_slots.len()).sum();
    if total_slots == 0 && bridge_secret_bytes(&bridge_secret).is_none() {
        return Err(ImportRefusal::NothingToRestore);
    }
    let mut signing_stripped = 0usize;
    for master in &mut masters {
        check_imported_slot_count(master.connection_slots.len())?;
        for slot in master.connection_slots.iter_mut() {
            signing_stripped += usize::from(admit_imported_slot(slot)?);
        }
    }
    Ok(StagedImport { masters, bridge_secret, signing_stripped, inventory, personas_unreadable: 0 })
}

/// The one-frame import's file shape, field for field the [`BackupPayload`]
/// of beta.45: no `personas` and no `persona_registry_unreadable`, so a
/// file that carries them (an old host passing a new file's masters
/// through) has them skipped by serde without a byte allocated for them,
/// and the board reads 0x52 exactly as it did (owner decision 5: the
/// registry travels only on the stream).
#[derive(Deserialize)]
struct OneFramePayload {
    #[allow(dead_code)]
    created_at: u64,
    #[allow(dead_code)]
    device_id: String,
    #[serde(deserialize_with = "capped_one_frame_masters")]
    masters: Vec<OneFrameMaster>,
    bridge_secret: String,
    #[serde(default)]
    note_inventory: Option<NoteInventory>,
    #[serde(default, deserialize_with = "lenient_count")]
    note_inventory_unreadable: u32,
}

/// [`BackupMaster`] as beta.45 read it.
#[derive(Deserialize)]
struct OneFrameMaster {
    slot: u8,
    #[allow(dead_code)]
    label: String,
    #[allow(dead_code)]
    mode: u8,
    #[serde(default)]
    #[allow(dead_code)]
    derivation_version: u8,
    pubkey: String,
    #[serde(deserialize_with = "capped_slots")]
    connection_slots: Vec<ConnectSlot>,
}

fn capped_one_frame_masters<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<OneFrameMaster>, D::Error> {
    crate::slot_codec::bounded(d, MAX_BACKUP_IDENTITIES, "too many identities")
}

/// A checked restore, ready for its card: the tables to install, each for
/// the device's own master slot it matched, in the backup's order, and the
/// persona registry entries it adds ([`RestorePlan::plan_personas`]).
#[derive(Debug)]
pub struct RestorePlan {
    pub restores: Vec<(u8, StagedSlots)>,
    /// Pairings that will actually be written (matched identities only).
    pub restore_slots: usize,
    /// Empty, or 64 hex digits [`bridge_secret_bytes`] decodes: a secret it
    /// cannot decode was dropped here, so it can neither be restored nor
    /// count as something to restore.
    pub bridge_secret: zeroize::Zeroizing<String>,
    pub signing_stripped: usize,
    pub inventory: InventoryReport,
    /// Each matched identity's carried personas, by device slot. After
    /// [`RestorePlan::plan_personas`], only those the board already serves
    /// (still checked by [`RestorePlan::verify_personas`]); the rest have
    /// moved to `additions`.
    pub personas: Vec<(u8, Vec<StagedPersona>)>,
    /// The personas the hold registers, each for its device slot: carried,
    /// checked, and not already on the board (by pubkey). Merge, add only
    /// (owner decision 1).
    pub additions: Vec<(u8, StagedPersona)>,
    /// The exporting board's unreadable registry entries, for the log.
    pub personas_unreadable: u32,
}

/// The rest of a restore's checks, after staging and before the card, for
/// both paths: nothing to restore, ambiguous client keys removed and grants
/// migrated per identity (`policy::migrate_client_grants`), the same identity
/// twice, and none of the backup's identities on this board. Unmatched
/// identities are validated like the rest, then dropped. `device_masters` is
/// each provisioned master's slot and x-only key.
pub fn plan_restore(staged: StagedImport, device_masters: &[(u8, [u8; 32])]) -> Result<RestorePlan, ImportRefusal> {
    let StagedImport { mut masters, mut bridge_secret, signing_stripped, inventory, personas_unreadable } = staged;
    if bridge_secret_bytes(&bridge_secret).is_none() {
        zeroize::Zeroize::zeroize(&mut *bridge_secret);
    }
    let total_slots: usize = masters.iter().map(|m| m.connection_slots.len()).sum();
    // A restore of personas alone is a restore (design 3.4): they count as
    // something to restore and, unmatched, as nothing on this board.
    let total_personas: usize = masters.iter().map(|m| m.personas.len()).sum();
    if total_slots == 0 && total_personas == 0 && bridge_secret.is_empty() {
        return Err(ImportRefusal::NothingToRestore);
    }
    for master in &mut masters {
        crate::policy::remove_ambiguous_pubkeys(&mut master.connection_slots);
        if crate::policy::migrate_client_grants(&mut master.connection_slots).is_err() {
            return Err(ImportRefusal::InvalidSlot);
        }
    }
    if masters.iter().enumerate().any(|(i, m)| masters[..i].iter().any(|previous| previous.pubkey == m.pubkey)) {
        return Err(ImportRefusal::DuplicateIdentity);
    }
    // The device slot, not the backup's slot number, is where a restore lands.
    let device: Vec<(u8, String)> =
        device_masters.iter().map(|(slot, key)| (*slot, crate::hex::hex_encode(key))).collect();
    let mut restores = Vec::new();
    let mut personas = Vec::new();
    let mut restore_slots = 0usize;
    for master in masters {
        if let Some((device_slot, _)) = device.iter().find(|(_, key)| *key == master.pubkey) {
            restore_slots += master.connection_slots.len();
            restores.push((*device_slot, master.connection_slots));
            if !master.personas.is_empty() {
                personas.push((*device_slot, master.personas));
            }
        }
    }
    if restores.is_empty() && (total_slots > 0 || total_personas > 0) {
        return Err(ImportRefusal::NoMatchingIdentity);
    }
    Ok(RestorePlan {
        restores,
        restore_slots,
        bridge_secret,
        signing_stripped,
        inventory,
        personas,
        additions: Vec::new(),
        personas_unreadable,
    })
}

impl RestorePlan {
    /// The personas part of the plan before the card (owner decisions 1,
    /// 4, 8), which looks at counts and keys only: the additions are the
    /// carried personas the board does not already serve
    /// (`registered(pubkey)`; where it does, its own entry and label stay,
    /// and the carried copy stays in `personas` for the check), and more
    /// than `room` of them (the registry's free places) is refused
    /// [`ImportRefusal::PersonaRoom`]; a heap that cannot hold the list of
    /// additions is [`ImportRefusal::LowMemory`]. Nothing is derived and
    /// nothing written. The card then counts `additions`.
    pub fn plan_personas(&mut self, registered: impl Fn(&[u8; 32]) -> bool, room: usize) -> Result<(), ImportRefusal> {
        // Counted first, then reserved fallibly (code 11, as staging is):
        // nothing proportional to the backup is allocated infallibly.
        let adding = self.personas.iter().flat_map(|(_, list)| list).filter(|p| !registered(&p.pubkey)).count();
        if adding > room {
            return Err(ImportRefusal::PersonaRoom);
        }
        let mut additions = Vec::new();
        additions.try_reserve_exact(adding).map_err(|_| ImportRefusal::LowMemory)?;
        for (device_slot, list) in &mut self.personas {
            // In place and in order (at most 64): no second list.
            let mut i = 0;
            while i < list.len() {
                if registered(&list[i].pubkey) {
                    i += 1;
                } else {
                    additions.push((*device_slot, list.remove(i)));
                }
            }
        }
        self.additions = additions;
        Ok(())
    }

    /// The check after the RESTORE card's hold and before any write (owner
    /// decision 3, moved after the hold on 2026-12-04): every carried
    /// persona of a matched identity, added or already served, must
    /// re-derive to its pubkey under the board's master
    /// (`derives(device_slot, persona)`: the master's secret in its own
    /// mode, `derive::persona_root` and `derive::derives_to`; a master that
    /// cannot derive, locked or failing, answers false), or the whole
    /// restore is refused [`ImportRefusal::PersonaMismatch`] with nothing
    /// written. Run only once a hold approved a card: a restore with no card
    /// writes nothing and is not checked, so no answer ever depends on a
    /// derivation without a press.
    pub fn verify_personas(&self, mut derives: impl FnMut(u8, &StagedPersona) -> bool) -> Result<(), ImportRefusal> {
        let held = self.personas.iter().flat_map(|(slot, list)| list.iter().map(move |p| (*slot, p)));
        let added = self.additions.iter().map(|(slot, p)| (*slot, p));
        for (slot, p) in added.chain(held) {
            if !derives(slot, p) {
                return Err(ImportRefusal::PersonaMismatch);
            }
        }
        Ok(())
    }

    /// Whether the hold writes the pairing tables: when it writes a pairing
    /// or empties an identity, as before personas. A restore that only adds
    /// personas writes no table (an empty table over an empty, readable one
    /// is still a write).
    pub fn writes_tables(&self, replaces: impl Fn(u8) -> bool) -> bool {
        restore_card(self.restore_slots, self.emptied(replaces), 0).is_some()
    }

    /// The largest compact record any restored table will be written as:
    /// the floor the registry's pre-card room check keeps free after its
    /// chunks (design 3.6), so the personas cannot take the room the tables
    /// need next. A table the record cannot hold is written as JSON; its
    /// slots' escaped floors stand in for it (`policy::slot_json_floor`).
    pub fn largest_table_record(&self) -> usize {
        self.restores
            .iter()
            .map(|(_, table)| match crate::pairing_record::encoded_len(table) {
                Ok(len) => len,
                Err(_) => table.iter().map(|s| crate::policy::slot_json_floor(s, &[])).sum(),
            })
            .max()
            .unwrap_or(0)
    }

    /// How many of the matched identities this restore empties: the backup
    /// holds none of their pairings, and the board holds some, or cannot
    /// say (`replaces`, the engine's `restore_replaces`: a quarantined table
    /// is erased by the restore's recovery, whatever it held).
    pub fn emptied(&self, replaces: impl Fn(u8) -> bool) -> usize {
        self.restores.iter().filter(|(slot, table)| table.is_empty() && replaces(*slot)).count()
    }

    /// The RESTORE card's two lines ([`restore_card`]), or `None` when the
    /// restore writes no pairing, empties no identity and adds no persona.
    /// With no card, every table in it is an empty one over an empty,
    /// readable one, no persona is added, and the caller writes nothing.
    /// Run after [`RestorePlan::plan_personas`], whose additions it counts.
    pub fn prompt(&self, replaces: impl Fn(u8) -> bool) -> Option<String> {
        restore_card(self.restore_slots, self.emptied(replaces), self.additions.len())
    }
}

/// The RESTORE card for a restore that writes `restore_slots` pairings,
/// empties `emptied` identities and adds `added` personas, or `None` when it
/// does none of them (design 3.5). Every line fits the narrowest panel in
/// the card's small font (ui-preview checks the widest: 256 pairings, 8
/// identities, 64 personas).
pub fn restore_card(restore_slots: usize, emptied: usize, added: usize) -> Option<String> {
    let identities = if emptied == 1 { "identity" } else { "identities" };
    let personas = if added == 1 { "persona" } else { "personas" };
    match (restore_slots, emptied, added) {
        (0, 0, 0) => None,
        (n, 0, 0) => Some(format!("Restore {n} slots?\nRenew app consent")),
        (0, m, 0) => Some(format!("Empty {m} {identities}?\nbackup holds no slots")),
        (n, m, 0) => Some(format!("Restore {n} slots?\nand empty {m} {identities}")),
        (0, 0, k) => Some(format!("Add {k} {personas}?\nbackup holds no slots")),
        (n, 0, k) => Some(format!("Restore {n} slots?\nand add {k} {personas}")),
        (0, m, k) => Some(format!("Empty {m} {identities}?\nand add {k} {personas}")),
        (n, m, k) => Some(format!("Restore {n} slots?\n+{k} {personas}, empty {m}")),
    }
}

/// The export card's second line (`Export backup?\n<summary>`): the counts
/// of what is about to leave, built in priority order and the softest clause
/// dropped rather than cut (firmware `backup::handle_export` drew it before
/// 2026-12-04). `personas` is `Some` only for a stream version 2 export,
/// the one that carries them; without it the line is what it was.
/// `unreadable` is what the exporting board could not read, notes and
/// persona entries together: a silently incomplete file is the failure the
/// counts exist to prevent, so it outranks the note count. Every line fits
/// the narrowest panel (ui-preview checks the widest).
pub fn export_summary(masters: usize, slots: usize, personas: Option<usize>, notes: usize, unreadable: u32) -> String {
    const CARD_LINE: usize = 25;
    let Some(personas) = personas else {
        // Version 1 and the one-frame export: the line as it always was.
        if notes == 0 && unreadable == 0 {
            return format!("{masters} masters/{slots} slots");
        }
        let counts = format!("{masters}m {slots}sl {notes}nt");
        let locked = if unreadable > 0 { format!(" {unreadable} UNREAD") } else { String::new() };
        let detail = format!("{counts}{locked}+amt/mint");
        return if detail.len() <= CARD_LINE { detail } else { format!("{counts}{locked}") };
    };
    // Version 2: 24 glyphs, what the 128x64 panel's span holds in the small
    // font (ui-preview). The note count only when there are notes, and it
    // goes before the unreadable warning does.
    const V2_LINE: usize = 24;
    let base = format!("{masters}m {slots}sl {personas}p");
    let notes = if notes > 0 { format!(" {notes}nt") } else { String::new() };
    let locked = match unreadable {
        0 => String::new(),
        n if n > 99 => String::from(" 99+ UNREAD"),
        n => format!(" {n} UNREAD"),
    };
    // "+amt/mint": the inventory carries amounts and mint hosts as well as
    // commitments; named only when there are notes.
    let detail = format!("{base}{notes}{locked}+amt/mint");
    if !notes.is_empty() && detail.len() <= V2_LINE {
        return detail;
    }
    let counts = format!("{base}{notes}{locked}");
    if counts.len() <= V2_LINE {
        return counts;
    }
    format!("{base}{locked}")
}

/// NACK payload when a backup is asked for without an authenticated bridge
/// session. The same words the import path and `vault.ts` already use.
pub const BACKUP_NACK_AUTH: &[u8] = b"bridge auth required";
/// NACK payload when the owner declines an export on the board.
pub const BACKUP_NACK_DECLINED: &[u8] = b"declined on the board";

/// Read `note_inventory_unreadable` the way the inventory itself is read:
/// anything that is not a valid u32 is treated as absent (0), never as an
/// error, so a garbage count cannot block the restore of identities and
/// slots.
pub(crate) fn lenient_count<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    d.deserialize_any(lenient::CountVisitor)
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_export_carries_each_key_once() {
        let k = |n: u8| [n; 32];
        // (slot, key, exportable): a key twice on one identity, a key on two
        // identities, an unexportable first copy, an unloaded identity.
        let entries = [
            (0, k(1), true),
            (0, k(2), true),
            (0, k(1), true),
            (1, k(2), true),
            (1, k(3), false),
            (1, k(3), true),
            (2, k(4), true),
            (1, k(4), true),
        ];
        assert_eq!(
            super::export_selection(&entries, &[0, 1]),
            [true, true, false, false, false, true, false, true],
        );
        assert_eq!(super::export_selection(&[], &[0]), Vec::<bool>::new());
    }

    #[test]
    fn a_restore_answer_follows_what_is_on_flash() {
        use super::{restore_answer, ImportRefusal as R, RegistryCount as C, RegistryEnd, RestoreTables as T};
        let end = |count, left_behind| RegistryEnd { count, left_behind };
        let ok = |refusal: Option<R>, registry_new| super::RestoreAnswer { refusal, registry_new };
        for tables in [T::Applied, T::NotRun, T::RolledBack, T::Unverified] {
            for count in [C::Base, C::Total, C::Unknown] {
                for left_behind in [false, true] {
                    let got = restore_answer(tables, end(count, left_behind));
                    let want = match (tables, count, left_behind) {
                        // Restored.
                        (T::Applied, C::Total, _) => ok(None, true),
                        // (a) exactly as before: code 8.
                        (T::NotRun | T::RolledBack, C::Base, false) => ok(Some(R::StorageFailed), false),
                        // (c) the count stayed new: code 9, and the
                        // personas flash holds are served.
                        (_, C::Total, _) => ok(Some(R::StorageFault), true),
                        // (b) leftovers past a count that is back, a count
                        // that is neither, tables not verified, or a
                        // committed registry with tables that claim to be
                        // saved but no new count: code 9, nothing served.
                        _ => ok(Some(R::StorageFault), false),
                    };
                    assert_eq!(got, want, "{tables:?} {count:?} left behind {left_behind}");
                    // The screen: code 8 or ending (b) (retry the same
                    // backup, after a restart when the retry's keys are
                    // blocked), or every other code 9.
                    use super::RestoreFailureScreen as S;
                    for blocked in [false, true] {
                        let screen = super::restore_failure_screen(tables, end(count, left_behind), blocked);
                        let want_screen = match (want.refusal, tables, count, left_behind) {
                            (None, ..) => None,
                            (Some(R::StorageFailed), ..) if blocked => Some(S::RestartThenRetry),
                            (Some(R::StorageFailed), ..) => Some(S::StorageError),
                            (_, T::NotRun | T::RolledBack, C::Base, true) if blocked => Some(S::RestartThenRetry),
                            (_, T::NotRun | T::RolledBack, C::Base, true) => Some(S::RetryRestore),
                            _ => Some(S::StorageFault),
                        };
                        assert_eq!(screen, want_screen, "{tables:?} {count:?} left behind {left_behind} blocked {blocked}: screen");
                    }
                }
            }
        }
    }

    /// The fixture `scripts/lib/backup-stream.test.mjs` also reads, so the
    /// JS reader (which Sapwood copies) and this one cannot drift.
    #[test]
    fn persona_entries_are_judged_as_the_shared_fixture_says() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/persona-entry-cases.json")).unwrap();
        let cases = fixture["cases"].as_array().unwrap();
        assert!(cases.len() > 30);
        for case in cases {
            let mut entry = case["entry"].clone();
            if let Some(fill) = case.get("pubkey_fill") {
                entry["pubkey"] = serde_json::json!(fill[0].as_str().unwrap().repeat(fill[1].as_u64().unwrap() as usize));
            }
            let list = serde_json::Value::Array(vec![entry]);
            let read: super::PersonaList = serde_json::from_value(list).unwrap();
            let ok = matches!(&read, super::PersonaList::Entries(e) if e.len() == 1);
            assert_eq!(ok, case["ok"].as_bool().unwrap(), "{}", case["why"]);
        }
    }

    use super::*;
    use crate::policy::ConnectSlot;

    fn sample_slot(index: u8, label: &str) -> ConnectSlot {
        ConnectSlot {
            slot_index: index,
            label: label.to_string(),
            secret: crate::policy::key_of(&"ab".repeat(32)),
            current_pubkey: Some(crate::policy::key_of(&"cc".repeat(32))),
            allowed_methods: vec!["sign_event".to_string(), "get_public_key".to_string()].into(),
            allowed_kinds: vec![1, 7],
            auto_approve: true,
            signing_approved: true,
            strict_permissions: false,
            authorized_pubkeys: vec![],
            escalate: false,
            petition_on_deny: false,
            audit_child_wrap: false,
            guardian_notice_wrap: false,
            bound_identity: None,
            approved_identities: String::new(),
            was_bound: false,
            client_grants: None,
        }
    }

    #[test]
    fn serde_roundtrip() {
        let payload = BackupPayload {
            persona_registry_unreadable: 0,
            created_at: 1_700_000_000,
            device_id: "dd".repeat(32),
            bridge_secret: "ee".repeat(32),
            note_inventory: None,
            note_inventory_unreadable: 0,
            masters: vec![BackupMaster {
                personas: None,
                slot: 0,
                label: "Personal".to_string(),
                mode: 1,
                derivation_version: 1,
                pubkey: "ff".repeat(32),
                connection_slots: vec![sample_slot(0, "nostrudel desktop")],
            }],
        };

        let json = serde_json::to_string(&payload).unwrap();
        let decoded: BackupPayload = serde_json::from_str(&json).unwrap();

        assert_eq!(decoded.created_at, 1_700_000_000);
        assert_eq!(decoded.device_id, "dd".repeat(32));
        assert_eq!(decoded.bridge_secret, "ee".repeat(32));
        assert_eq!(decoded.masters.len(), 1);

        let master = &decoded.masters[0];
        assert_eq!(master.slot, 0);
        assert_eq!(master.label, "Personal");
        assert_eq!(master.mode, 1);
        assert_eq!(master.derivation_version, 1);
        assert_eq!(master.pubkey, "ff".repeat(32));
        assert_eq!(master.connection_slots.len(), 1);
        assert_eq!(master.connection_slots[0].label, "nostrudel desktop");
        assert_eq!(master.connection_slots[0].slot_index, 0);
    }

    #[test]
    fn historical_backup_without_derivation_version_defaults_to_zero() {
        let json = r#"{
            "created_at": 1700000000,
            "device_id": "legacy-device",
            "masters": [{
                "slot": 0,
                "label": "Legacy",
                "mode": 1,
                "pubkey": "legacy-pubkey",
                "connection_slots": []
            }],
            "bridge_secret": "legacy-bridge-secret"
        }"#;

        let decoded: BackupPayload = serde_json::from_str(json).unwrap();

        assert_eq!(decoded.masters[0].derivation_version, 0);
    }

    #[test]
    fn empty_masters_roundtrip() {
        let payload = BackupPayload {
            persona_registry_unreadable: 0,
            created_at: 1_600_000_000,
            device_id: "aa".repeat(32),
            bridge_secret: "bb".repeat(32),
            note_inventory: None,
            note_inventory_unreadable: 0,
            masters: vec![],
        };

        let json = serde_json::to_string(&payload).unwrap();
        let decoded: BackupPayload = serde_json::from_str(&json).unwrap();

        assert_eq!(decoded.created_at, 1_600_000_000);
        assert!(decoded.masters.is_empty());
    }

    #[test]
    fn multiple_masters_multiple_slots() {
        let payload = BackupPayload {
            persona_registry_unreadable: 0,
            created_at: 1_750_000_000,
            device_id: "11".repeat(32),
            bridge_secret: "22".repeat(32),
            note_inventory: None,
            note_inventory_unreadable: 0,
            masters: vec![
                BackupMaster {
                    personas: None,
                    slot: 0,
                    label: "Work".to_string(),
                    mode: 2,
                    derivation_version: 1,
                    pubkey: "33".repeat(32),
                    connection_slots: vec![
                        sample_slot(0, "Bark browser"),
                        sample_slot(1, "nostrudel desktop"),
                    ],
                },
                BackupMaster {
                    personas: None,
                    slot: 1,
                    label: "Personal".to_string(),
                    mode: 0,
                    derivation_version: 0,
                    pubkey: "44".repeat(32),
                    connection_slots: vec![],
                },
            ],
        };

        let json = serde_json::to_string(&payload).unwrap();
        let decoded: BackupPayload = serde_json::from_str(&json).unwrap();

        assert_eq!(decoded.masters.len(), 2);

        let work = &decoded.masters[0];
        assert_eq!(work.label, "Work");
        assert_eq!(work.mode, 2);
        assert_eq!(work.connection_slots.len(), 2);
        assert_eq!(work.connection_slots[0].label, "Bark browser");
        assert_eq!(work.connection_slots[1].label, "nostrudel desktop");

        let personal = &decoded.masters[1];
        assert_eq!(personal.label, "Personal");
        assert_eq!(personal.mode, 0);
        assert!(personal.connection_slots.is_empty());
    }

    // ---- note inventory (#86) ----
    //
    // The wire shape here is a contract with Sapwood's `isNoteInventory`
    // (src/lib/backup.ts). These tests pin the JSON exactly as that parser
    // reads it, so a drift on this side fails here rather than at a restore.

    fn sample_entry() -> NoteInventoryEntry {
        NoteInventoryEntry {
            id: "a1b2c3d4".to_string(),
            commitment: "11".repeat(32),
            state: "confirmed".to_string(),
            amount_msat: 21_000,
            host: "mint.example/w".to_string(),
            key_index: None,
            created_at: 100,
            updated_at: 100,
        }
    }

    fn payload_with(inventory: Option<Vec<NoteInventoryEntry>>) -> BackupPayload {
        payload_full(inventory, 0)
    }

    fn payload_full(
        inventory: Option<Vec<NoteInventoryEntry>>,
        unreadable: u32,
    ) -> BackupPayload {
        BackupPayload {
            persona_registry_unreadable: 0,
            created_at: 1,
            device_id: "dd".repeat(32),
            bridge_secret: "ee".repeat(32),
            masters: vec![sample_master()],
            note_inventory: inventory.map(NoteInventory::Entries),
            note_inventory_unreadable: unreadable,
        }
    }

    fn sample_master() -> BackupMaster {
        BackupMaster {
            personas: None,
            slot: 0,
            label: "Personal".to_string(),
            mode: 1,
            derivation_version: 1,
            pubkey: "ff".repeat(32),
            connection_slots: vec![sample_slot(0, "nostrudel desktop")],
        }
    }

    #[test]
    fn inventory_serialises_in_the_shape_the_reader_checks() {
        let payload = payload_with(Some(vec![sample_entry()]));
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&payload).unwrap()).unwrap();
        let entry = &json["note_inventory"][0];

        assert_eq!(entry["id"], "a1b2c3d4");
        assert_eq!(entry["commitment"], "11".repeat(32));
        assert_eq!(entry["state"], "confirmed");
        assert_eq!(entry["amount_msat"], 21_000);
        assert_eq!(entry["host"], "mint.example/w");
        // null, not absent: the reader distinguishes "no key" from a key at
        // index 0, and `undefined` would fail its `key_index === null` arm.
        assert!(entry["key_index"].is_null());
        assert_eq!(entry["created_at"], 100);
        assert_eq!(entry["updated_at"], 100);
        assert_eq!(entry.as_object().unwrap().len(), 8, "no extra fields");
    }

    #[test]
    fn a_key_note_carries_its_index_and_a_pubkey_commitment() {
        let entry = NoteInventoryEntry {
            key_index: Some(7),
            commitment: "5d".repeat(32),
            ..sample_entry()
        };
        assert!(entry.well_formed());
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&entry).unwrap()).unwrap();
        assert_eq!(json["key_index"], 7);
        assert_eq!(json["commitment"], "5d".repeat(32));
    }

    #[test]
    fn a_locker_with_no_notes_still_says_so() {
        let payload = payload_with(Some(vec![]));
        let json = serde_json::to_string(&payload).unwrap();
        assert!(json.contains("\"note_inventory\":[]"));
        let decoded: BackupPayload = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.note_inventory, Some(NoteInventory::Entries(vec![])));
    }

    #[test]
    fn a_backup_with_no_locker_omits_the_field_entirely() {
        // Soft mode, and every backup written before #86. An absent field is
        // "this backup makes no claim about notes", which is not the same
        // statement as "this device held none".
        let json = serde_json::to_string(&payload_with(None)).unwrap();
        assert!(!json.contains("note_inventory"));
    }

    #[test]
    fn historical_backup_without_an_inventory_parses_unchanged() {
        let json = r#"{
            "created_at": 1700000000,
            "device_id": "legacy-device",
            "masters": [],
            "bridge_secret": "legacy-bridge-secret"
        }"#;
        let decoded: BackupPayload = serde_json::from_str(json).unwrap();
        assert!(decoded.note_inventory.is_none());
        assert_eq!(decoded.bridge_secret, "legacy-bridge-secret");
    }

    #[test]
    fn firmware_that_predates_the_field_still_reads_a_new_backup() {
        // The old struct, field for field, with no `note_inventory` and no
        // `deny_unknown_fields`, which is precisely why this works, and why
        // this test exists to stop anyone adding one.
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct OldPayload {
            created_at: u64,
            device_id: String,
            masters: Vec<BackupMaster>,
            bridge_secret: String,
        }

        let json = serde_json::to_string(&payload_with(Some(vec![sample_entry()]))).unwrap();
        let old: OldPayload = serde_json::from_str(&json).expect("unknown field tolerated");
        assert_eq!(old.bridge_secret, "ee".repeat(32));
    }

    #[test]
    fn shape_check_matches_the_readers_rules() {
        assert!(sample_entry().well_formed());

        let bad = |f: fn(&mut NoteInventoryEntry)| {
            let mut e = sample_entry();
            f(&mut e);
            assert!(!e.well_formed(), "should be rejected");
        };

        bad(|e| e.id = "A1B2C3D4".to_string()); // uppercase
        bad(|e| e.id = "a1b2c3d".to_string()); // seven
        bad(|e| e.commitment = "not-a-hash".to_string());
        bad(|e| e.commitment = "11".repeat(31));
        bad(|e| e.state = "melted".to_string());
        bad(|e| e.host = "x".repeat(65));
        bad(|e| e.amount_msat = u64::MAX);
    }

    #[test]
    fn an_import_only_ever_counts_an_inventory() {
        let mut entries = vec![sample_entry(); 3];
        entries[1].state = "wibble".to_string();
        let report = inspect_imported_inventory(&payload_with(Some(entries)));
        assert_eq!(report.entries, 3);
        assert_eq!(report.malformed, 1);
        assert!(!report.over_cap);

        let over = inspect_imported_inventory(&payload_with(Some(vec![
            sample_entry();
            MAX_NOTE_INVENTORY + 1
        ])));
        assert!(over.over_cap);

        assert_eq!(
            inspect_imported_inventory(&payload_with(None)),
            InventoryReport::default()
        );
    }

    // ---- a locked board must not export a lie ----

    #[test]
    fn an_export_that_could_not_read_every_note_says_so_in_the_file() {
        // The case this exists for: a board locked at rest, where every
        // record is sealed and the locker reads none of them. Without the
        // count, this file is byte-identical to one taken on an empty
        // locker, and the owner is told a loss is nil when it is unknown.
        let locked = payload_full(Some(vec![]), 4);
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&locked).unwrap()).unwrap();
        assert_eq!(json["note_inventory"].as_array().unwrap().len(), 0);
        assert_eq!(json["note_inventory_unreadable"], 4);

        let empty = payload_full(Some(vec![]), 0);
        let empty_json = serde_json::to_string(&empty).unwrap();
        assert!(!empty_json.contains("note_inventory_unreadable"), "zero is omitted");

        // And the two are distinguishable after a round trip, which is the
        // whole claim.
        let locked_back: BackupPayload =
            serde_json::from_str(&serde_json::to_string(&locked).unwrap()).unwrap();
        let empty_back: BackupPayload = serde_json::from_str(&empty_json).unwrap();
        assert_eq!(locked_back.note_inventory_unreadable, 4);
        assert_eq!(empty_back.note_inventory_unreadable, 0);
        assert_eq!(
            locked_back.note_inventory.as_ref().map(NoteInventory::entries),
            empty_back.note_inventory.as_ref().map(NoteInventory::entries),
            "the inventories are identical; only the count tells them apart"
        );
    }

    #[test]
    fn a_partly_readable_locker_reports_both_halves() {
        let partial = payload_full(Some(vec![sample_entry()]), 2);
        let report = inspect_imported_inventory(&partial);
        assert_eq!(report.entries, 1);
        assert_eq!(report.unreadable_notes, 2);
        assert!(!report.unreadable_field);
    }

    #[test]
    fn a_historical_backup_reads_the_count_as_zero() {
        let json = r#"{
            "created_at": 1,
            "device_id": "legacy",
            "masters": [],
            "bridge_secret": "legacy"
        }"#;
        let decoded: BackupPayload = serde_json::from_str(json).unwrap();
        assert_eq!(decoded.note_inventory_unreadable, 0);
        assert!(decoded.note_inventory.is_none());
    }

    // ---- an inventory must never cost an owner their pairings ----

    /// Every shape a `note_inventory` has no business being, including one a
    /// future firmware might legitimately write.
    #[cfg(test)]
    const HOSTILE_INVENTORIES: &[&str] = &[
        "42",
        "\"a string\"",
        "null",
        "{\"not\":\"a list\"}",
        "[1,2,3]",
        "[{\"id\":42}]",
        // An entry missing required fields.
        "[{\"id\":\"a1b2c3d4\"}]",
        // Nested, and far larger than any locker could hold.
        "[[[[[1]]]]]",
        // An entry written against the pre-release field name. The inventory
        // is a record, not a restore, so an unrecognised entry shape costs
        // nothing but the record: it is ignored, and the slots still come
        // back.
        "[{\"id\":\"a1b2c3d4\",\"secret_hash\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"state\":\"spent\",\"amount_msat\":1,\"host\":\"m\",\"key_index\":null,\"created_at\":1,\"updated_at\":1}]",
    ];

    #[test]
    fn a_garbage_inventory_still_restores_masters_and_slots() {
        for hostile in HOSTILE_INVENTORIES {
            let json = format!(
                r#"{{"created_at":1,"device_id":"dd","bridge_secret":"ee",
                     "masters":[{{"slot":0,"label":"Personal","mode":1,
                       "derivation_version":1,"pubkey":"ff","connection_slots":[]}}],
                     "note_inventory":{hostile}}}"#
            );
            let decoded: BackupPayload = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("inventory {hostile} blocked the restore: {e}"));

            // The part that matters survived, untouched and still strict.
            assert_eq!(decoded.masters.len(), 1);
            assert_eq!(decoded.masters[0].label, "Personal");
            assert_eq!(decoded.bridge_secret, "ee");

            // And not one of these shapes yields an entry: each is either
            // absent or declared unreadable. Never an error, never acted on.
            let report = inspect_imported_inventory(&decoded);
            assert_eq!(report.entries, 0, "inventory {hostile} produced entries");
            assert!(
                decoded
                    .note_inventory
                    .as_ref()
                    .map(NoteInventory::entries)
                    .unwrap_or(&[])
                    .is_empty()
            );
        }
    }

    #[test]
    fn an_oversized_inventory_does_not_block_a_restore_either() {
        let entry = serde_json::to_string(&sample_entry()).unwrap();
        let huge: Vec<String> = (0..200).map(|_| entry.clone()).collect();
        let json = format!(
            r#"{{"created_at":1,"device_id":"dd","bridge_secret":"ee",
                 "masters":[{{"slot":0,"label":"Personal","mode":1,
                   "derivation_version":1,"pubkey":"ff","connection_slots":[]}}],
                 "note_inventory":[{}]}}"#,
            huge.join(",")
        );
        let decoded: BackupPayload = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.masters.len(), 1);
        let report = inspect_imported_inventory(&decoded);
        assert!(report.over_cap);
        assert_eq!(report.entries, 200);
    }

    #[test]
    fn a_future_entry_field_parses_rather_than_reading_as_unreadable() {
        // Forward compatibility in the other direction: this firmware must
        // read tomorrow's entries, not throw the whole inventory away.
        let json = r#"{"created_at":1,"device_id":"dd","bridge_secret":"ee","masters":[],
             "note_inventory":[{"id":"a1b2c3d4",
               "commitment":"1111111111111111111111111111111111111111111111111111111111111111",
               "state":"spent","amount_msat":1,"host":"m","key_index":null,
               "created_at":1,"updated_at":1,"future_field":{"deep":[1,2,3]}}]}"#;
        let decoded: BackupPayload = serde_json::from_str(json).unwrap();
        let report = inspect_imported_inventory(&decoded);
        assert!(!report.unreadable_field);
        assert_eq!(report.entries, 1);
        assert_eq!(report.malformed, 0);
    }

    #[test]
    fn a_wholly_unreadable_inventory_is_reported_as_such() {
        let json = r#"{"created_at":1,"device_id":"dd","bridge_secret":"ee",
                       "masters":[],"note_inventory":"nonsense"}"#;
        let decoded: BackupPayload = serde_json::from_str(json).unwrap();
        assert_eq!(decoded.note_inventory, Some(NoteInventory::Unreadable));
        let report = inspect_imported_inventory(&decoded);
        assert!(report.unreadable_field);
        assert_eq!(report.entries, 0);
        // Re-serialising drops what it could not read rather than passing on
        // a shape it does not understand.
        let out = serde_json::to_string(&decoded).unwrap();
        assert!(out.contains("\"note_inventory\":null"));
    }

    #[test]
    fn a_garbage_unreadable_count_still_restores_masters_and_slots() {
        for hostile in ["\"four\"", "-1", "2.5", "4294967296", "{\"n\":4}", "[4]", "null", "true"] {
            let json = format!(
                r#"{{"created_at":1,"device_id":"dd","bridge_secret":"ee",
                     "masters":[{{"slot":0,"label":"Personal","mode":1,
                       "derivation_version":1,"pubkey":"ff","connection_slots":[]}}],
                     "note_inventory":[],"note_inventory_unreadable":{hostile}}}"#
            );
            let decoded: BackupPayload = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("count {hostile} blocked the restore: {e}"));
            assert_eq!(decoded.masters.len(), 1);
            assert_eq!(decoded.masters[0].label, "Personal");
            assert_eq!(decoded.note_inventory_unreadable, 0, "count {hostile} read as a number");
        }
        // A valid count still reads as itself.
        let ok = r#"{"created_at":1,"device_id":"dd","bridge_secret":"ee","masters":[],
                     "note_inventory_unreadable":4}"#;
        assert_eq!(serde_json::from_str::<BackupPayload>(ok).unwrap().note_inventory_unreadable, 4);
    }

    #[test]
    fn import_refusal_codes_are_wire_format() {
        // Sapwood maps these numbers to messages: a renumbering would tell
        // the owner the wrong thing, so pin every one.
        let pinned = [
            (ImportRefusal::Malformed, 1),
            (ImportRefusal::NothingToRestore, 2),
            (ImportRefusal::TooManySlots, 3),
            (ImportRefusal::InvalidSlot, 4),
            (ImportRefusal::DuplicateIdentity, 5),
            (ImportRefusal::NoMatchingIdentity, 6),
            (ImportRefusal::Declined, 7),
            (ImportRefusal::StorageFailed, 8),
            (ImportRefusal::StorageFault, 9),
            (ImportRefusal::TransferIncomplete, 10),
            (ImportRefusal::LowMemory, 11),
        ];
        for (reason, code) in pinned {
            assert_eq!(reason.response(), [0x00, code]);
        }
    }
}
