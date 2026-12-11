//! Guessing a file extension from content, because I2PFS keeps no file names or types.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Extension for the most common formats, from the first bytes of a file.
#[must_use]
pub fn sniff(head: &[u8]) -> Option<&'static str> {
    let at = |off: usize, sig: &[u8]| head.get(off..off + sig.len()) == Some(sig);
    Some(match head {
        _ if at(4, b"ftyp") => match head.get(8..12) {
            Some(b"qt  ") => "mov",
            Some(b"M4A ") => "m4a",
            Some(b"heic" | b"heix") => "heic",
            _ => "mp4",
        },
        _ if at(0, &[0x1A, 0x45, 0xDF, 0xA3]) => {
            if head.windows(4).take(64).any(|w| w == b"webm") {
                "webm"
            } else {
                "mkv"
            }
        }
        _ if at(0, b"RIFF") && at(8, b"AVI ") => "avi",
        _ if at(0, b"RIFF") && at(8, b"WAVE") => "wav",
        _ if at(0, b"RIFF") && at(8, b"WEBP") => "webp",
        _ if at(0, b"FLV") => "flv",
        _ if at(0, b"OggS") => "ogg",
        _ if at(0, b"fLaC") => "flac",
        _ if at(0, b"ID3")
            || at(0, &[0xFF, 0xFB])
            || at(0, &[0xFF, 0xF3])
            || at(0, &[0xFF, 0xF2]) =>
        {
            "mp3"
        }
        _ if at(0, &[0x89, b'P', b'N', b'G']) => "png",
        _ if at(0, &[0xFF, 0xD8, 0xFF]) => "jpg",
        _ if at(0, b"GIF8") => "gif",
        _ if at(0, b"%PDF") => "pdf",
        _ if at(0, b"PK\x03\x04") => "zip",
        _ if at(0, &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) => "7z",
        _ if at(0, b"Rar!") => "rar",
        _ if at(0, &[0x1F, 0x8B]) => "gz",
        _ if !head.is_empty() && !head.contains(&0) && std::str::from_utf8(head).is_ok() => "txt",
        _ => return None,
    })
}

/// If `path` has no extension, appends the sniffed one by renaming the file (never
/// overwriting). Returns the final path.
#[must_use]
pub fn add_extension(path: &Path) -> PathBuf {
    if path.extension().is_some() {
        return path.to_path_buf();
    }
    let mut head = Vec::with_capacity(512);
    if File::open(path)
        .and_then(|f| f.take(512).read_to_end(&mut head))
        .is_err()
    {
        return path.to_path_buf();
    }
    let Some(ext) = sniff(&head) else {
        return path.to_path_buf();
    };
    let target = path.with_extension(ext);
    if target.exists() || std::fs::rename(path, &target).is_err() {
        return path.to_path_buf();
    }
    target
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_formats() {
        assert_eq!(sniff(b"\0\0\0\x20ftypisom\0\0\x02\0"), Some("mp4"));
        assert_eq!(sniff(b"\0\0\0\x14ftypqt  "), Some("mov"));
        assert_eq!(sniff(b"RIFF\x10\0\0\0AVI LIST"), Some("avi"));
        assert_eq!(
            sniff(&[
                0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x82, 0x84, b'w', b'e', b'b', b'm'
            ]),
            Some("webm")
        );
        assert_eq!(
            sniff(&[
                0x1A, 0x45, 0xDF, 0xA3, 0x01, b'm', b'a', b't', b'r', b'o', b's', b'k', b'a'
            ]),
            Some("mkv")
        );
        assert_eq!(sniff(b"ID3\x04"), Some("mp3"));
        assert_eq!(sniff(b"\x89PNG\r\n"), Some("png"));
        assert_eq!(sniff(b"%PDF-1.7"), Some("pdf"));
        assert_eq!(sniff(b"hello world\n"), Some("txt"));
        assert_eq!(sniff(&[0, 1, 2, 3, 0xFE]), None);
        assert_eq!(sniff(b""), None);
    }

    #[test]
    fn extension_added_only_when_missing_and_never_overwrites() {
        let dir = tempfile::tempdir().expect("tmp");
        let movie = dir.path().join("movie");
        std::fs::write(&movie, b"\0\0\0\x20ftypisom").expect("write");
        assert_eq!(add_extension(&movie), dir.path().join("movie.mp4"));
        assert!(dir.path().join("movie.mp4").exists() && !movie.exists());

        let named = dir.path().join("clip.avi");
        std::fs::write(&named, b"\0\0\0\x20ftypisom").expect("write");
        assert_eq!(add_extension(&named), named, "user-chosen extension kept");

        let again = dir.path().join("movie");
        std::fs::write(&again, b"\0\0\0\x20ftypisom").expect("write");
        assert_eq!(
            add_extension(&again),
            again,
            "existing movie.mp4 is not overwritten"
        );

        let blob = dir.path().join("blob");
        std::fs::write(&blob, [0u8, 1, 2, 0xFE]).expect("write");
        assert_eq!(add_extension(&blob), blob, "unknown type left alone");
    }
}
