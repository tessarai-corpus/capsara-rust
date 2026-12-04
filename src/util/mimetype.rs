//! MIME type lookup by file extension, with Node's `path.extname` semantics.

/// The extension of the last path segment as Node's `path.extname` gives it: the text from the
/// last dot, or `""` when there is no dot, the only dot leads the name (a dotfile), or the name is
/// made of dots alone.
fn extname(path: &str) -> &str {
    let basename = path.rsplit(['/', '\\']).next().unwrap_or_default();
    if basename.chars().all(|ch| ch == '.') {
        return "";
    }
    match basename.rfind('.') {
        None | Some(0) => "",
        Some(index) => basename.get(index..).unwrap_or_default(),
    }
}

/// Looks up the MIME type of a path, file name or extension (`file.pdf`, `.pdf` or `pdf`).
///
/// A bare extension without a dot (`pdf`) is accepted; `.pdf` on its own is a dotfile and is
/// not, as in the other SDKs. Lookup is case-insensitive. Returns `None` for an unknown or
/// missing extension.
pub(crate) fn lookup_mime_type(path: &str) -> Option<&'static str> {
    if path.is_empty() {
        return None;
    }
    let mut ext = extname(path).to_ascii_lowercase();
    if ext.is_empty() && !path.contains('/') && !path.contains('\\') {
        if !path.contains('.') {
            ext = format!(".{}", path.to_ascii_lowercase());
        } else if path.ends_with('.') {
            return None;
        }
    }
    if ext.is_empty() {
        return None;
    }
    mime_for_extension(&ext)
}

/// The extension table the other SDKs carry, keyed by lowercase extension with its dot.
fn mime_for_extension(ext: &str) -> Option<&'static str> {
    Some(match ext {
        // Documents - PDF
        ".pdf" => "application/pdf",
        // Documents - Microsoft Office
        ".doc" => "application/msword",
        ".docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".xls" => "application/vnd.ms-excel",
        ".xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ".ppt" => "application/vnd.ms-powerpoint",
        ".pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        // Documents - OpenDocument
        ".odt" => "application/vnd.oasis.opendocument.text",
        ".ods" => "application/vnd.oasis.opendocument.spreadsheet",
        ".odp" => "application/vnd.oasis.opendocument.presentation",
        // Images
        ".jpg" | ".jpeg" => "image/jpeg",
        ".png" => "image/png",
        ".gif" => "image/gif",
        ".bmp" => "image/bmp",
        ".tif" | ".tiff" => "image/tiff",
        ".webp" => "image/webp",
        ".svg" => "image/svg+xml",
        ".heic" => "image/heic",
        ".heif" => "image/heif",
        // Audio
        ".mp3" => "audio/mpeg",
        ".wav" => "audio/wav",
        ".m4a" => "audio/mp4",
        ".aac" => "audio/aac",
        ".ogg" => "audio/ogg",
        ".wma" => "audio/x-ms-wma",
        ".flac" => "audio/flac",
        // Video
        ".mp4" => "video/mp4",
        ".mov" => "video/quicktime",
        ".avi" => "video/x-msvideo",
        ".wmv" => "video/x-ms-wmv",
        ".mkv" => "video/x-matroska",
        ".webm" => "video/webm",
        ".m4v" => "video/x-m4v",
        ".3gp" => "video/3gpp",
        ".ts" => "video/mp2t",
        // Text/Data
        ".txt" | ".iif" => "text/plain",
        ".csv" => "text/csv",
        ".json" => "application/json",
        ".xml" | ".acord" => "application/xml",
        ".html" | ".htm" => "text/html",
        ".rtf" => "application/rtf",
        // Archives
        ".zip" => "application/zip",
        ".gz" | ".gzip" => "application/gzip",
        ".tar" => "application/x-tar",
        ".7z" => "application/x-7z-compressed",
        ".rar" => "application/vnd.rar",
        // Email
        ".eml" => "message/rfc822",
        ".msg" => "application/vnd.ms-outlook",
        // Insurance industry formats
        ".al3" => "application/x-al3",
        ".tt2" => "application/x-turbotag",
        ".idx" => "application/x-index",
        // EDI/Financial formats
        ".edi" | ".x12" | ".837" | ".835" | ".834" | ".270" | ".271" | ".820" | ".850" | ".856"
        | ".810" => "application/EDI-X12",
        // Financial data formats
        ".ofx" => "application/x-ofx",
        ".qfx" => "application/x-qfx",
        ".qbo" => "application/x-qbo",
        ".qif" => "application/x-qif",
        // Database/Reporting
        ".mdb" | ".accdb" => "application/x-msaccess",
        ".dbf" => "application/x-dbf",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{extname, lookup_mime_type};

    #[test]
    fn extname_follows_node() {
        assert_eq!(extname("file.pdf"), ".pdf");
        assert_eq!(extname("/path/to/file.PDF"), ".PDF");
        assert_eq!(extname("C:\\Users\\Document.DOCX"), ".DOCX");
        assert_eq!(extname("archive.tar.gz"), ".gz");
        assert_eq!(extname("file."), ".");
        assert_eq!(extname(".bashrc"), "");
        assert_eq!(extname("/path/to/.json"), "");
        assert_eq!(extname(".bashrc.swp"), ".swp");
        assert_eq!(extname("."), "");
        assert_eq!(extname(".."), "");
        assert_eq!(extname("noext"), "");
        assert_eq!(extname("dir.d/file"), "");
        assert_eq!(extname(""), "");
    }

    #[test]
    fn paths_names_and_bare_extensions_resolve_case_insensitively() {
        assert_eq!(
            lookup_mime_type("/path/to/document.pdf"),
            Some("application/pdf")
        );
        assert_eq!(
            lookup_mime_type("C:\\Users\\Documents\\file.docx"),
            Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        );
        assert_eq!(lookup_mime_type("archive.tar.gz"), Some("application/gzip"));
        assert_eq!(lookup_mime_type("pdf"), Some("application/pdf"));
        assert_eq!(lookup_mime_type("HtMl"), Some("text/html"));
        assert_eq!(
            lookup_mime_type("/path/to/FILE.PDF"),
            Some("application/pdf")
        );
        assert_eq!(lookup_mime_type("dashcam.ts"), Some("video/mp2t"));
        assert_eq!(lookup_mime_type("claim.837"), Some("application/EDI-X12"));
        assert_eq!(lookup_mime_type("ledger.iif"), Some("text/plain"));
    }

    #[test]
    fn dotfiles_trailing_dots_and_unknowns_give_none() {
        for path in [
            "",
            "/path/to/json",
            "C:\\Users\\file",
            "./folder/document",
            "/path/to/.json",
            ".gitignore",
            "C:\\Users\\.config",
            ".pdf",
            ".html",
            "file.",
            "/path/to/file.",
            ".",
            "..",
            "file.unknown123",
            "xyz789",
        ] {
            assert_eq!(lookup_mime_type(path), None, "{path:?}");
        }
    }
}
