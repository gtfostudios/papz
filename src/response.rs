//! MCP Markdown and `CallToolResult` formatter (independent Rust implementation).
//! Section layout studied from upstream Playwright MCP (`response.ts`) for drop-in client compatibility.

use crate::context::{PendingDialog, PendingFileChooser, TabHeader};
use base64::Engine as _;
use serde_json::{json, Value};

#[derive(Debug, Default)]
pub struct ToolResponse {
    errors: Vec<String>,
    results: Vec<String>,
    tabs: Vec<TabHeader>,
    modal: Option<PendingDialog>,
    file_chooser: Option<PendingFileChooser>,
    snapshot_yaml: Option<String>,
    images: Vec<(Vec<u8>, String)>,
}

impl ToolResponse {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_error(&mut self, msg: impl Into<String>) {
        self.errors.push(msg.into());
    }

    pub fn add_result(&mut self, text: impl Into<String>) {
        self.results.push(text.into());
    }

    pub fn set_tabs(&mut self, tabs: Vec<TabHeader>) {
        self.tabs = tabs;
    }

    pub fn set_modal(&mut self, modal: Option<PendingDialog>) {
        self.modal = modal;
    }

    pub fn set_file_chooser(&mut self, chooser: Option<PendingFileChooser>) {
        self.file_chooser = chooser;
    }

    pub fn set_snapshot(&mut self, yaml: impl Into<String>) {
        self.snapshot_yaml = Some(yaml.into());
    }

    pub fn add_image(&mut self, bytes: Vec<u8>, mime_type: impl Into<String>) {
        self.images.push((bytes, mime_type.into()));
    }

    /// Render response sections into structured MCP Markdown.
    pub fn render_markdown(&self) -> String {
        let mut out: Vec<String> = Vec::new();

        if !self.errors.is_empty() {
            out.push("### Error".to_string());
            out.extend(self.errors.iter().cloned());
        }

        if !self.results.is_empty() {
            out.push("### Result".to_string());
            out.extend(self.results.iter().cloned());
        }

        if self.tabs.len() > 1 {
            out.push("### Open tabs".to_string());
            for t in &self.tabs {
                let marker = if t.current { " (current)" } else { "" };
                out.push(format!("- {}:{} [{}]({})", t.index, marker, t.title, t.url));
            }
        }

        if let Some(cur) = self.tabs.iter().find(|t| t.current).or(self.tabs.first()) {
            out.push("### Page".to_string());
            out.push(format!("- Page URL: {}", cur.url));
            out.push(format!("- Page Title: {}", cur.title));
        }

        if self.modal.is_some() || self.file_chooser.is_some() {
            out.push("### Modal state".to_string());
            if let Some(ref dlg) = self.modal {
                out.push(format!(
                    "- [{} dialog with message \"{}\"]: can be handled by \"browser_handle_dialog\"",
                    dlg.dialog_type, dlg.message
                ));
            }
            if let Some(ref fc) = self.file_chooser {
                out.push(format!(
                    "- [File chooser ({})]: can be handled by \"browser_file_upload\"",
                    fc.mode
                ));
            }
        }

        if let Some(ref snap) = self.snapshot_yaml {
            out.push("### Snapshot".to_string());
            out.push("```yaml".to_string());
            out.push(snap.clone());
            out.push("```".to_string());
        }

        out.join("\n")
    }

    /// Serialize into an MCP `CallToolResult` JSON object.
    pub fn to_mcp_result(&self) -> Value {
        let text = self.render_markdown();
        let mut content: Vec<Value> = vec![json!({
            "type": "text",
            "text": text,
        })];

        for (bytes, mime) in &self.images {
            let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
            content.push(json!({
                "type": "image",
                "data": encoded,
                "mimeType": mime,
            }));
        }

        let mut obj = json!({ "content": content });
        if !self.errors.is_empty() {
            if let Some(map) = obj.as_object_mut() {
                map.insert("isError".to_string(), Value::Bool(true));
            }
        }
        obj
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_mcp_markdown_sections() {
        let mut resp = ToolResponse::new();
        resp.add_result("Navigated to http://127.0.0.1/");
        resp.set_tabs(vec![TabHeader {
            index: 0,
            url: "http://127.0.0.1/".to_string(),
            title: "Example Fixture".to_string(),
            current: true,
        }]);
        resp.set_snapshot("- heading \"Hello\" [ref=e1]");

        let md = resp.render_markdown();
        assert!(md.contains("### Result\nNavigated to http://127.0.0.1/"));
        assert!(
            md.contains("### Page\n- Page URL: http://127.0.0.1/\n- Page Title: Example Fixture")
        );
        assert!(md.contains("### Snapshot\n```yaml\n- heading \"Hello\" [ref=e1]\n```"));

        let mcp = resp.to_mcp_result();
        assert_eq!(mcp["content"][0]["type"], "text");
        assert!(mcp.get("isError").is_none());
    }
}
