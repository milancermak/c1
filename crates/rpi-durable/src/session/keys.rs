use crate::ids::{ConversationId, DocumentId, EntryId, SubmissionId, TaskId};
use crate::types::{DocumentScope, StorageWrite};

pub const ROOTS_KEY: &str = "roots";
pub const INTENT_KEY: &str = "intent";
pub const ALL_KEYS: &str = "*";

pub fn task_key(id: TaskId) -> String {
    format!("task:{id}")
}

pub fn conversation_key(id: ConversationId) -> String {
    format!("conv:{id}")
}

pub fn entry_key(id: EntryId) -> String {
    format!("entry:{id}")
}

pub fn append_key(id: ConversationId) -> String {
    format!("entry-append:{id}")
}

pub fn submission_key(id: SubmissionId) -> String {
    format!("sub:{id}")
}

pub fn request_key(conversation_id: ConversationId, request_id: &str) -> String {
    format!("req:{conversation_id}:{request_id}")
}

pub fn document_key(address_id: &str) -> String {
    format!("doc:{address_id}")
}

pub fn incarnation_key(id: DocumentId) -> String {
    format!("docid:{id}")
}

pub fn scope_key(scope: &DocumentScope) -> String {
    match scope {
        DocumentScope::Session => "docscope:session".to_owned(),
        DocumentScope::Conversation { conversation_id } => format!("docscope:c{conversation_id}"),
        DocumentScope::Task { task_id } => format!("docscope:t{task_id}"),
    }
}

pub fn owned_key(node: &str) -> String {
    format!("owned:{node}")
}

pub fn table_keys(writes: &[StorageWrite], keys: &mut Vec<String>) {
    for write in writes {
        match write {
            StorageWrite::Conversation(val) => keys.push(conversation_key(val.id)),
            StorageWrite::Entry(val) => {
                keys.push(entry_key(val.id));
                keys.push(append_key(val.conversation_id));
            }
            StorageWrite::Task(val) => keys.push(task_key(val.id)),
            StorageWrite::Submission(val) => {
                keys.push(submission_key(val.id));
                if let Some(ref req_id) = val.request_id {
                    keys.push(request_key(val.conversation_id, req_id));
                }
            }
            _ => {}
        }
    }
}
