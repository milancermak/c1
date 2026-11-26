use std::collections::{HashMap, VecDeque};

use crate::ids::{ConversationId, EntryId};
use crate::types::{EntryRecord, StorageWrite};

const LATEST_CAPACITY: usize = 4096;
const MARKER_CAPACITY: usize = 256;

#[derive(Debug, Clone)]
struct BoundedMap<V> {
    capacity: usize,
    order: VecDeque<ConversationId>,
    map: HashMap<ConversationId, V>,
}

impl<V: Clone> BoundedMap<V> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::new(),
            map: HashMap::new(),
        }
    }

    fn use_key(&mut self, key: ConversationId) -> Option<V> {
        let val = self.map.get(&key)?.clone();
        if self.order.back() != Some(&key) {
            self.order.retain(|&k| k != key);
            self.order.push_back(key);
        }
        Some(val)
    }

    fn peek(&self, key: ConversationId) -> Option<&V> {
        self.map.get(&key)
    }

    fn put(&mut self, key: ConversationId, val: V) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.map.entry(key) {
            e.insert(val);
            if self.order.back() != Some(&key) {
                self.order.retain(|&k| k != key);
                self.order.push_back(key);
            }
            return;
        }
        self.map.insert(key, val);
        self.order.push_back(key);
        while self.map.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Bounded LRU cache of newest entry ID and newest head marker per conversation
/// (`@earendil-works/pi-durable/session/conversation-tails`).
#[derive(Debug, Clone)]
pub struct ConversationTails {
    latest: BoundedMap<Option<EntryId>>,
    markers: BoundedMap<Option<EntryRecord>>,
}

impl Default for ConversationTails {
    fn default() -> Self {
        Self::new()
    }
}

impl ConversationTails {
    pub fn new() -> Self {
        Self {
            latest: BoundedMap::new(LATEST_CAPACITY),
            markers: BoundedMap::new(MARKER_CAPACITY),
        }
    }

    pub fn get_latest(&mut self, conversation_id: ConversationId) -> Option<Option<EntryId>> {
        self.latest.use_key(conversation_id)
    }

    pub fn record_latest(&mut self, conversation_id: ConversationId, latest: Option<EntryId>) {
        self.latest.put(conversation_id, latest);
    }

    pub fn get_marker(
        &mut self,
        conversation_id: ConversationId,
        at_or_before: Option<EntryId>,
    ) -> Option<Option<EntryRecord>> {
        let marker = self.markers.use_key(conversation_id)?;
        match marker {
            None => Some(None),
            Some(ref entry) => {
                if at_or_before.is_none_or(|cap| cap >= entry.id) {
                    Some(Some(entry.clone()))
                } else {
                    None
                }
            }
        }
    }

    pub fn record_marker(
        &mut self,
        conversation_id: ConversationId,
        at_or_before: Option<EntryId>,
        found: Option<EntryRecord>,
    ) {
        let latest = self.latest.peek(conversation_id).copied();
        if at_or_before.is_none()
            || latest.is_some_and(|l| l.unwrap_or(0) <= at_or_before.unwrap_or(0))
        {
            self.markers.put(conversation_id, found);
        }
    }

    pub fn peek_latest(&self, conversation_id: ConversationId) -> Option<Option<EntryId>> {
        self.latest.peek(conversation_id).copied()
    }

    pub fn apply(&mut self, writes: &[StorageWrite]) {
        for write in writes {
            match write {
                StorageWrite::Conversation(conv) => {
                    if conv.parent.is_some() {
                        continue;
                    }
                    self.latest.put(conv.id, None);
                    self.markers.put(conv.id, None);
                }
                StorageWrite::Entry(entry) => {
                    self.latest.put(entry.conversation_id, Some(entry.id));
                    if entry.head.is_some() {
                        self.markers
                            .put(entry.conversation_id, Some(entry.clone()));
                    }
                }
                _ => {}
            }
        }
    }

    pub fn size(&self) -> usize {
        self.latest.len()
    }

    pub fn markers_size(&self) -> usize {
        self.markers.len()
    }
}
