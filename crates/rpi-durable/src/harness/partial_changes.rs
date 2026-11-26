use std::collections::BTreeMap;

use rpi_ai::utils::ToolCallArgumentsStream;
use rpi_ai::{AssistantContentBlock, AssistantMessage, AssistantMessageEvent};

/// Tracks streaming `AssistantMessageEvent` deltas and maintains a live partial `AssistantMessage`.
#[derive(Debug, Default)]
pub struct PartialAssistantTracker {
    partial: Option<AssistantMessage>,
    arg_streams: BTreeMap<usize, ToolCallArgumentsStream>,
}

impl PartialAssistantTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn partial(&self) -> Option<&AssistantMessage> {
        self.partial.as_ref()
    }

    /// Applies one `AssistantMessageEvent` and returns the updated partial `AssistantMessage` if changed.
    pub fn apply(&mut self, event: &AssistantMessageEvent) -> Option<AssistantMessage> {
        match event {
            AssistantMessageEvent::Start { partial }
            | AssistantMessageEvent::TextStart { partial, .. }
            | AssistantMessageEvent::ThinkingStart { partial, .. }
            | AssistantMessageEvent::ToolCallStart { partial, .. } => {
                self.partial = Some(partial.clone());
                self.partial.clone()
            }
            AssistantMessageEvent::TextDelta { partial, .. }
            | AssistantMessageEvent::TextEnd { partial, .. }
            | AssistantMessageEvent::ThinkingDelta { partial, .. }
            | AssistantMessageEvent::ThinkingEnd { partial, .. } => {
                self.partial = Some(partial.clone());
                self.partial.clone()
            }
            AssistantMessageEvent::ToolCallDelta {
                content_index,
                delta,
                partial,
            } => {
                let mut next = partial.clone();
                let stream = self.arg_streams.entry(*content_index).or_default();
                let parsed_args = stream.append(delta);
                if let Some(AssistantContentBlock::ToolCall(tc)) =
                    next.content.get_mut(*content_index)
                    && !parsed_args.is_empty()
                {
                    tc.arguments = parsed_args;
                }
                self.partial = Some(next.clone());
                Some(next)
            }
            AssistantMessageEvent::ToolCallEnd {
                content_index,
                tool_call,
                partial,
            } => {
                self.arg_streams.remove(content_index);
                let mut next = partial.clone();
                if let Some(slot) = next.content.get_mut(*content_index) {
                    *slot = AssistantContentBlock::ToolCall(tool_call.clone());
                }
                self.partial = Some(next.clone());
                Some(next)
            }
            AssistantMessageEvent::Done { message, .. }
            | AssistantMessageEvent::Error { error: message, .. } => {
                self.arg_streams.clear();
                self.partial = Some(message.clone());
                Some(message.clone())
            }
        }
    }
}
