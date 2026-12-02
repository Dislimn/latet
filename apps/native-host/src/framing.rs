//! Chrome Native Messaging & OS Named Pipe 4-byte little-endian length-prefixed framing.
//!
//! Security guarantees:
//! - Exact Chrome Native Messaging wire framing: `[len: u32 LE][payload: len bytes]`.
//! - Enforces strict hard maximum frame sizes BEFORE allocating any buffer (blocking OOM DoS
//!   on forged 4-byte lengths like `0xFFFF_FFFF`).
//! - Enforces Chrome's 1 MiB (`1,048,576` B) host-to-extension hard ceiling (`CHROME_MAX_HOST_TO_EXT_BYTES`)
//!   and an even tighter `MAX_IPC_FRAME_BYTES` (512 KiB) default cap across the bridge IPC pipe.

use std::io::{self, Read, Write};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Exact Chrome Native Messaging maximum message size from native host to extension (1 MiB).
pub const CHROME_MAX_HOST_TO_EXT_BYTES: usize = 1_048_576;

/// Strict default cap enforced on all bridge IPC frames (512 KiB — well under Chrome's 1 MiB cap,
/// comfortably fits multi-tx `signAllTransactions` while preventing memory exhaustion).
pub const MAX_IPC_FRAME_BYTES: usize = 512 * 1024;

#[derive(Debug, Error)]
pub enum FramingError {
    #[error("clean EOF while waiting for next frame")]
    Eof,

    #[error("truncated frame header or payload")]
    Truncated,

    #[error("empty frame (length == 0) is rejected")]
    EmptyFrame,

    #[error("frame length ({actual} bytes) exceeds strict cap ({limit} bytes)")]
    FrameTooLarge { actual: usize, limit: usize },

    #[error("I/O error during framing: {0}")]
    Io(#[from] io::Error),
}

/// Synchronously reads one 4-byte LE framed message (used by `stdin` in Chrome Native Messaging).
///
/// Validates `1 <= len <= max_bytes` BEFORE allocating `Vec<u8>`.
pub fn read_frame_sync<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, FramingError> {
    let cap = max_bytes.min(CHROME_MAX_HOST_TO_EXT_BYTES);
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut len_buf[read_so_far..])? {
            0 if read_so_far == 0 => return Err(FramingError::Eof),
            0 => return Err(FramingError::Truncated),
            n => read_so_far += n,
        }
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Err(FramingError::EmptyFrame);
    }
    if len > cap {
        return Err(FramingError::FrameTooLarge {
            actual: len,
            limit: cap,
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            FramingError::Truncated
        } else {
            FramingError::Io(e)
        }
    })?;
    Ok(payload)
}

/// Synchronously writes one 4-byte LE framed message (used by `stdout` in Chrome Native Messaging).
pub fn write_frame_sync<W: Write>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), FramingError> {
    let cap = max_bytes.min(CHROME_MAX_HOST_TO_EXT_BYTES);
    if payload.is_empty() {
        return Err(FramingError::EmptyFrame);
    }
    if payload.len() > cap {
        return Err(FramingError::FrameTooLarge {
            actual: payload.len(),
            limit: cap,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| FramingError::FrameTooLarge {
        actual: payload.len(),
        limit: cap,
    })?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Asynchronously reads one 4-byte LE framed message from a Named Pipe / Unix Socket.
///
/// Validates `1 <= len <= max_bytes` BEFORE allocating `Vec<u8>`.
pub async fn read_frame_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, FramingError> {
    let cap = max_bytes.min(CHROME_MAX_HOST_TO_EXT_BYTES);
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut len_buf[read_so_far..]).await? {
            0 if read_so_far == 0 => return Err(FramingError::Eof),
            0 => return Err(FramingError::Truncated),
            n => read_so_far += n,
        }
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Err(FramingError::EmptyFrame);
    }
    if len > cap {
        return Err(FramingError::FrameTooLarge {
            actual: len,
            limit: cap,
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            FramingError::Truncated
        } else {
            FramingError::Io(e)
        }
    })?;
    Ok(payload)
}

/// Asynchronously writes one 4-byte LE framed message to a Named Pipe / Unix Socket.
pub async fn write_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), FramingError> {
    let cap = max_bytes.min(CHROME_MAX_HOST_TO_EXT_BYTES);
    if payload.is_empty() {
        return Err(FramingError::EmptyFrame);
    }
    if payload.len() > cap {
        return Err(FramingError::FrameTooLarge {
            actual: payload.len(),
            limit: cap,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| FramingError::FrameTooLarge {
        actual: payload.len(),
        limit: cap,
    })?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn sync_framing_roundtrip_and_oom_dos_rejection() {
        let mut wire = Vec::new();
        write_frame_sync(&mut wire, br#"{"ok":true}"#, MAX_IPC_FRAME_BYTES).expect("write");
        assert_eq!(&wire[..4], &(11u32.to_le_bytes()));

        let mut cur = Cursor::new(wire);
        let decoded = read_frame_sync(&mut cur, MAX_IPC_FRAME_BYTES).expect("read");
        assert_eq!(decoded, br#"{"ok":true}"#);
        assert!(matches!(
            read_frame_sync(&mut cur, MAX_IPC_FRAME_BYTES),
            Err(FramingError::Eof)
        ));

        // Forged 4 GiB length header MUST fail immediately without attempting allocation!
        let mut oom_attack = Cursor::new(0xFFFF_FFFFu32.to_le_bytes());
        assert!(matches!(
            read_frame_sync(&mut oom_attack, MAX_IPC_FRAME_BYTES),
            Err(FramingError::FrameTooLarge { .. })
        ));

        // Length 0 rejected.
        let mut zero_frame = Cursor::new(0u32.to_le_bytes());
        assert!(matches!(
            read_frame_sync(&mut zero_frame, MAX_IPC_FRAME_BYTES),
            Err(FramingError::EmptyFrame)
        ));

        // Truncated header & truncated body rejected.
        let mut trunc_hdr = Cursor::new([1u8, 2u8]);
        assert!(matches!(
            read_frame_sync(&mut trunc_hdr, MAX_IPC_FRAME_BYTES),
            Err(FramingError::Truncated)
        ));
        let mut trunc_body = Cursor::new([10u8, 0, 0, 0, b'a', b'b']);
        assert!(matches!(
            read_frame_sync(&mut trunc_body, MAX_IPC_FRAME_BYTES),
            Err(FramingError::Truncated)
        ));

        // Exceeding Chrome 1 MiB cap rejected on write.
        let oversized = vec![b'x'; CHROME_MAX_HOST_TO_EXT_BYTES + 1];
        let mut sink = Vec::new();
        assert!(matches!(
            write_frame_sync(&mut sink, &oversized, CHROME_MAX_HOST_TO_EXT_BYTES + 100),
            Err(FramingError::FrameTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn async_framing_roundtrip_and_limits() {
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        let write_task = tokio::spawn(async move {
            write_frame_async(&mut tx, br#"{"id":"1","ok":true}"#, MAX_IPC_FRAME_BYTES)
                .await
                .expect("write");
        });
        let got = read_frame_async(&mut rx, MAX_IPC_FRAME_BYTES)
            .await
            .expect("read");
        write_task.await.expect("join");
        assert_eq!(got, br#"{"id":"1","ok":true}"#);

        // Forged huge length over async pipe rejected before allocation.
        let (mut tx2, mut rx2) = tokio::io::duplex(64);
        tx2.write_all(&0x7FFF_FFFFu32.to_le_bytes())
            .await
            .expect("write raw");
        assert!(matches!(
            read_frame_async(&mut rx2, MAX_IPC_FRAME_BYTES).await,
            Err(FramingError::FrameTooLarge { .. })
        ));
    }
}
