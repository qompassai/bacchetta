//! The rmcp `ServerHandler`: a thin shell over the crate's pure
//! dispatch (`crate::call_tool`). Protocol pinning follows the
//! fleet contract — `supported_protocol_versions` names exactly
//! the modern era (2026-07-28), and the era guard in `main`
//! answers anything older before the SDK sees it.

use std::borrow::Cow;
use std::path::PathBuf;

use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
    Implementation, InitializeResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion,
    ServerCapabilities,
};
use rmcp::service::{RequestContext, RoleServer};
use serde_json::Value;

use crate::{CallError, catalog};

#[derive(Clone)]
pub struct CurriculumServer {
    root: PathBuf,
}

impl CurriculumServer {
    pub fn new(root: PathBuf) -> Self {
        CurriculumServer { root }
    }
}

fn text_result(text: String, is_error: bool) -> CallToolResult {
    let content = vec![ContentBlock::text(text)];
    if is_error {
        CallToolResult::error(content)
    } else {
        CallToolResult::success(content)
    }
}

impl ServerHandler for CurriculumServer {
    fn get_info(&self) -> InitializeResult {
        let mut server_info = Implementation::default();
        server_info.name = "bacchetta-curriculum".to_string();
        server_info.version = env!("CARGO_PKG_VERSION").to_string();
        let mut capabilities = ServerCapabilities::builder().enable_tools().build();
        if let Some(tools) = capabilities.tools.as_mut() {
            tools.list_changed = Some(false);
        }
        let mut info = InitializeResult::default();
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        info.capabilities = capabilities;
        info.server_info = server_info;
        info
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[ProtocolVersion::V_2026_07_28])
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: catalog::tool_definitions(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let name = request.name.to_string();
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        // The artefact reads are file IO over small files; run
        // them on a blocking thread so a slow filesystem never
        // stalls the runtime's other tasks.
        let root = self.root.clone();
        let result = tokio::task::spawn_blocking(move || {
            crate::call_tool(&root, &name, &arguments)
        })
        .await
        .map_err(|e| ErrorData::internal_error(format!("dispatch task failed: {e}"), None))?;
        let result = match result {
            Ok(value) => text_result(serde_json::to_string(&value).unwrap_or_default(), false),
            Err(CallError::Tool(error)) => text_result(
                serde_json::to_string(&serde_json::json!({
                    "error": {"kind": "artefact", "message": error.0}
                }))
                .unwrap_or_default(),
                true,
            ),
            Err(CallError::Args(error)) => {
                return Err(ErrorData::invalid_params(error.0, None));
            }
        };
        Ok(result.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_pins_the_modern_era() {
        let server = CurriculumServer::new(PathBuf::from("."));
        let info = server.get_info();
        assert_eq!(info.protocol_version, ProtocolVersion::V_2026_07_28);
        assert_eq!(info.server_info.name, "bacchetta-curriculum");
        let supported = server.supported_protocol_versions();
        assert_eq!(supported.as_ref(), [ProtocolVersion::V_2026_07_28]);
    }
}
