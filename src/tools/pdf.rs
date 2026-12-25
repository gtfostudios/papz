//! PDF export tool (`pdf` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/pdf.ts`.

use crate::context::BrowserContextManager;
use crate::engine::EngineCapabilities;
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::Context;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_PDF_SAVE: ToolDef = ToolDef {
    name: "browser_pdf_save",
    capability: "pdf",
    description: "Save the current page as a PDF file.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "filename": {
                    "type": "string",
                    "description": "Optional file path to save the PDF to (defaults to outputDir/page-{timestamp}.pdf)."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_pdf_save,
};

fn handle_pdf_save(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let filename = args.get("filename").and_then(Value::as_str);
        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        EngineCapabilities::require(engine.capabilities().pdf, "PDF export", engine.kind())?;

        let bytes = engine
            .print_to_pdf(&sid, true, true, cfg.action_timeout)
            .await?;

        let out_path = BrowserContextManager::resolve_output_path(&cfg, filename, "page", "pdf")?;
        if let Some(parent) = out_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        tokio::fs::write(&out_path, &bytes)
            .await
            .with_context(|| format!("failed to write PDF {}", out_path.display()))?;

        let mut resp = ToolResponse::new();
        resp.add_result(format!("- [Page as pdf]({})", out_path.display()));
        Ok(resp.to_mcp_result())
    })
}
