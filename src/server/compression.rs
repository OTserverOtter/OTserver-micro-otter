//! HTTP response gzip compression helper.
//!
//! Compresses responses with gzip only when `server.compression` is enabled, the client
//! advertises `gzip` in `Accept-Encoding` (with non-zero q-value), and the uncompressed
//! payload is at least 256 bytes.

use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;
use http::HeaderMap;
use http::header::ACCEPT_ENCODING;

/// Minimum uncompressed response body size (in bytes) required before applying gzip.
pub const GZIP_MIN_BYTES: usize = 256;

/// Returns `true` if `Accept-Encoding` permits `gzip` with a non-zero quality weight.
pub fn accepts_gzip(headers: &HeaderMap) -> bool {
    for value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for part in raw.split(',') {
            let mut segments = part.split(';');
            let coding = segments.next().unwrap_or("").trim().to_ascii_lowercase();
            if coding != "gzip" {
                continue;
            }
            let mut rejected = false;
            for param in segments {
                let param = param.trim().to_ascii_lowercase();
                if let Some(q_str) = param.strip_prefix("q=")
                    && let Ok(q) = q_str.trim().parse::<f32>()
                    && q <= 0.0
                {
                    rejected = true;
                }
            }
            if !rejected {
                return true;
            }
        }
    }
    false
}

/// Attempts to gzip-compress `body` when enabled, above [`GZIP_MIN_BYTES`], and accepted
/// by the client. Returns `None` without allocating when compression is skipped.
pub(crate) fn try_compress(body: &[u8], enabled: bool, headers: &HeaderMap) -> Option<Vec<u8>> {
    if !enabled || body.len() < GZIP_MIN_BYTES || !accepts_gzip(headers) {
        return None;
    }

    let mut encoder = GzEncoder::new(Vec::with_capacity(body.len() / 2), Compression::fast());
    if encoder.write_all(body).is_err() {
        return None;
    }
    encoder.finish().ok()
}

/// Conditionally gzip-compresses `body`. Returns `(output_bytes, was_compressed)`.
pub fn maybe_compress(body: &[u8], enabled: bool, headers: &HeaderMap) -> (Vec<u8>, bool) {
    match try_compress(body, enabled, headers) {
        Some(compressed) => (compressed, true),
        None => (body.to_vec(), false),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use flate2::read::GzDecoder;
    use http::HeaderValue;

    use super::*;

    #[test]
    fn skips_small_bodies_and_respects_q_zero() {
        let mut h = HeaderMap::new();
        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate"));
        let small = vec![b'a'; 128];
        let (out, compressed) = maybe_compress(&small, true, &h);
        assert!(!compressed);
        assert_eq!(out, small);

        let mut h_zero = HeaderMap::new();
        h_zero.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip;q=0"));
        assert!(!accepts_gzip(&h_zero));
    }

    #[test]
    fn compresses_large_bodies_when_enabled() {
        let mut h = HeaderMap::new();
        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("br, gzip"));
        let large = b"{\"hello\":\"world\"}".repeat(30);
        let (out, compressed) = maybe_compress(&large, true, &h);
        assert!(compressed);
        assert!(out.len() < large.len());

        let mut decoder = GzDecoder::new(&out[..]);
        let mut roundtrip = Vec::new();
        decoder.read_to_end(&mut roundtrip).unwrap();
        assert_eq!(roundtrip, large);
    }
}
