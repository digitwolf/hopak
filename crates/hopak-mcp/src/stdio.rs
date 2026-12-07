//! Bounded newline-delimited JSON-RPC 2.0 stdio transport for `hopak-mcp`.
//!
//! Designed for local MCP clients such as Claude Code (`claude mcp add hopak -- hopak mcp`).
//! Every incoming line is bounded to [`MAX_MCP_MESSAGE_BYTES`] before buffering, responses are
//! flushed immediately after each newline, and all logs stay strictly on stderr.

use hopak_web::perms::VaultScope;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::backend::McpBackend;
use crate::error::McpError;
use crate::protocol::{ERR_INVALID_REQUEST, JsonRpcResponse, MAX_MCP_MESSAGE_BYTES};
use crate::server::McpServer;

/// Outcome of reading one bounded line from an async buffered reader.
enum BoundedLine {
    /// Clean end-of-file with no trailing data.
    Eof,
    /// Complete line (without trailing `\r\n` or `\n`) within the size limit.
    Line(String),
    /// Line exceeded `max_bytes`; remainder up to `\n` (or EOF) was discarded safely.
    TooLarge,
    /// Line contained invalid UTF-8 bytes.
    InvalidUtf8,
}

/// Runs the stdio JSON-RPC 2.0 loop until EOF or `shutdown` completes.
///
/// Locks and zeroizes `session_scope` (and any shared startup vault scope) before returning.
pub async fn serve_stdio<B, R, W, F>(
    server: &McpServer<B>,
    session_scope: VaultScope,
    mut reader: R,
    mut writer: W,
    shutdown: F,
) -> Result<(), McpError>
where
    B: McpBackend,
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
    F: Future<Output = ()>,
{
    let mut shutdown = std::pin::pin!(shutdown);
    let actor_label = "mcp:stdio";

    let loop_result = loop {
        // Cancel-safe: `read_bounded_line` is dropped only on process shutdown; once `shutdown`
        // fires we exit immediately without needing partial stdin bytes.
        let next = tokio::select! {
            biased;
            () = &mut shutdown => break Ok(()),
            res = read_bounded_line(&mut reader, MAX_MCP_MESSAGE_BYTES) => res,
        };

        let line = match next {
            Ok(BoundedLine::Eof) => break Ok(()),
            Ok(BoundedLine::Line(line)) => line,
            Ok(BoundedLine::TooLarge) => {
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    format!("message exceeds maximum size of {MAX_MCP_MESSAGE_BYTES} bytes"),
                );
                if let Err(err) = write_response(&mut writer, &err_resp).await {
                    break Err(err);
                }
                continue;
            }
            Ok(BoundedLine::InvalidUtf8) => {
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "incoming JSON-RPC line is not valid UTF-8",
                );
                if let Err(err) = write_response(&mut writer, &err_resp).await {
                    break Err(err);
                }
                continue;
            }
            Err(source) => {
                break Err(McpError::Io {
                    context: "reading MCP stdio frame",
                    source,
                });
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(response) = server.handle_raw(trimmed, &session_scope, actor_label).await
            && let Err(err) = write_response(&mut writer, &response).await
        {
            break Err(err);
        }
    };

    server.lock_vault_scope(&session_scope).await;
    server.lock_shared_vault().await;
    loop_result
}

/// Reads a single newline-terminated line while strictly bounding buffered memory to `max_bytes`.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut exceeded = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if exceeded {
                return Ok(BoundedLine::TooLarge);
            }
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(decode_utf8_line(buf));
        }

        let newline_pos = available.iter().position(|&b| b == b'\n');
        let (chunk, found_newline) = match newline_pos {
            Some(pos) => (available.get(..=pos).unwrap_or_default(), true),
            None => (available, false),
        };
        let chunk_len = chunk.len();

        if !exceeded {
            let content_slice = if found_newline {
                chunk.get(..chunk_len.saturating_sub(1)).unwrap_or_default()
            } else {
                chunk
            };
            if buf.len().saturating_add(content_slice.len()) > max_bytes {
                exceeded = true;
                buf.clear();
            } else {
                buf.extend_from_slice(content_slice);
            }
        }

        reader.consume(chunk_len);

        if found_newline {
            if exceeded {
                return Ok(BoundedLine::TooLarge);
            }
            if buf.last() == Some(&b'\r') {
                let _cr = buf.pop();
            }
            return Ok(decode_utf8_line(buf));
        }
    }
}

fn decode_utf8_line(bytes: Vec<u8>) -> BoundedLine {
    match String::from_utf8(bytes) {
        Ok(text) => BoundedLine::Line(text),
        Err(_) => BoundedLine::InvalidUtf8,
    }
}

async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &JsonRpcResponse,
) -> Result<(), McpError> {
    let mut encoded = serde_json::to_vec(response).map_err(|source| McpError::Json {
        context: "encoding MCP stdio response",
        source,
    })?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await.map_err(|source| McpError::Io {
        context: "writing MCP stdio response",
        source,
    })?;
    writer.flush().await.map_err(|source| McpError::Io {
        context: "flushing MCP stdio response",
        source,
    })?;
    Ok(())
}
