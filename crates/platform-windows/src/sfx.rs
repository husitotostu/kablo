use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const SFX_MAGIC: &[u8; 8] = b"KABLOSFX";
pub const SFX_TRAILER_LEN: u64 = 48;
pub const MAX_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

pub const ALLOWED_PACKAGE_FILES: &[&str] = &[
    "kablo.exe",
    "kablo-daemon.exe",
    "kablo-gui.exe",
    "kablo-service.exe",
    "kablo.ico",
    "install.ps1",
    "uninstall.ps1",
];

pub fn extract_verified_sfx_payload(exe_path: &Path, dest_dir: &Path) -> io::Result<()> {
    let mut file = File::open(exe_path)?;
    let total_len = file.metadata()?.len();
    if total_len < SFX_TRAILER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "installer file is missing embedded payload trailer",
        ));
    }

    file.seek(SeekFrom::End(-(SFX_TRAILER_LEN as i64)))?;
    let mut trailer = [0u8; 48];
    file.read_exact(&mut trailer)?;

    let Some(magic) = trailer.get(40..48) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid installer trailer",
        ));
    };
    if magic != SFX_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "this kablo-setup.exe stub has no embedded package payload",
        ));
    }

    let len_bytes: [u8; 8] = trailer
        .get(0..8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid payload length"))?;
    let compressed_len = u64::from_le_bytes(len_bytes);
    let expected_hash: [u8; 32] = trailer
        .get(8..40)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid payload hash"))?;

    if compressed_len == 0
        || compressed_len > MAX_COMPRESSED_BYTES
        || compressed_len > total_len.saturating_sub(SFX_TRAILER_LEN)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "embedded payload length is out of bounds",
        ));
    }

    let payload_offset = total_len - SFX_TRAILER_LEN - compressed_len;
    file.seek(SeekFrom::Start(payload_offset))?;
    let cap = usize::try_from(compressed_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "payload too large"))?;
    let mut compressed = vec![0u8; cap];
    file.read_exact(&mut compressed)?;

    let actual_hash = Sha256::digest(&compressed);
    if AsRef::<[u8]>::as_ref(&actual_hash) != expected_hash.as_slice() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "embedded installer payload SHA-256 verification failed",
        ));
    }

    let mut decoder = DeflateDecoder::new(compressed.as_slice()).take(MAX_UNCOMPRESSED_BYTES + 1);
    let mut raw = Vec::new();
    decoder.read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_UNCOMPRESSED_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "decompressed installer payload exceeds safety limit",
        ));
    }

    unpack_archive_bytes(&raw, dest_dir)
}

fn unpack_archive_bytes(raw: &[u8], dest_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dest_dir)?;
    let mut cursor = 0usize;
    let mut seen = BTreeSet::new();

    while cursor < raw.len() {
        let name_len = usize::from(read_u16_le(raw, &mut cursor)?);
        if name_len == 0 || name_len > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid archive entry name length",
            ));
        }
        let name_bytes = read_slice(raw, &mut cursor, name_len)?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 archive entry"))?;
        if !ALLOWED_PACKAGE_FILES.contains(&name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected file in installer payload: {name}"),
            ));
        }
        if !seen.insert(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate file in installer payload: {name}"),
            ));
        }

        let data_len = usize::try_from(read_u64_le(raw, &mut cursor)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "entry size overflow"))?;
        let data = read_slice(raw, &mut cursor, data_len)?;
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest_dir.join(name))?;
        out.write_all(data)?;
    }

    for &required in ALLOWED_PACKAGE_FILES {
        if !seen.contains(required) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("missing required file in installer payload: {required}"),
            ));
        }
    }
    Ok(())
}

fn read_u16_le(buf: &[u8], cursor: &mut usize) -> io::Result<u16> {
    let bytes: [u8; 2] = read_slice(buf, cursor, 2)?
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u16"))?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], cursor: &mut usize) -> io::Result<u64> {
    let bytes: [u8; 8] = read_slice(buf, cursor, 8)?
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u64"))?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_slice<'a>(buf: &'a [u8], cursor: &mut usize, len: usize) -> io::Result<&'a [u8]> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "archive offset overflow"))?;
    let slice = buf
        .get(*cursor..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated archive entry"))?;
    *cursor = end;
    Ok(slice)
}

pub fn pack_sfx_trailer(files: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    for &(name, data) in files {
        let name_len = u16::try_from(name.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "entry name too long"))?;
        let data_len = u64::try_from(data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "entry too large"))?;
        raw.extend_from_slice(&name_len.to_le_bytes());
        raw.extend_from_slice(name.as_bytes());
        raw.extend_from_slice(&data_len.to_le_bytes());
        raw.extend_from_slice(data);
    }
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&raw)?;
    let compressed = encoder.finish()?;
    let hash = Sha256::digest(&compressed);
    let compressed_len = u64::try_from(compressed.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "payload too large"))?;

    let mut out = compressed;
    out.extend_from_slice(&compressed_len.to_le_bytes());
    out.extend_from_slice(AsRef::<[u8]>::as_ref(&hash));
    out.extend_from_slice(SFX_MAGIC);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("kablo-sfx-{label}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn round_trips_verified_sfx_archive() -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_temp_dir("ok");
        fs::create_dir_all(&root)?;
        let exe_path = root.join("kablo-setup.exe");
        let out_dir = root.join("out");

        let mut blob = b"MZ_STUB_PREFIX".to_vec();
        let files: Vec<(&str, &[u8])> = ALLOWED_PACKAGE_FILES
            .iter()
            .map(|&name| (name, name.as_bytes()))
            .collect();
        blob.extend_from_slice(&pack_sfx_trailer(&files)?);
        fs::write(&exe_path, &blob)?;

        extract_verified_sfx_payload(&exe_path, &out_dir)?;
        for &name in ALLOWED_PACKAGE_FILES {
            assert_eq!(fs::read(out_dir.join(name))?, name.as_bytes());
        }
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn rejects_tampered_hash_and_unexpected_files() -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_temp_dir("bad");
        fs::create_dir_all(&root)?;
        let exe_path = root.join("tampered.exe");
        let out_dir = root.join("out");

        let files: Vec<(&str, &[u8])> = ALLOWED_PACKAGE_FILES
            .iter()
            .map(|&name| (name, b"payload".as_slice()))
            .collect();
        let mut blob = b"MZ".to_vec();
        blob.extend_from_slice(&pack_sfx_trailer(&files)?);
        if let Some(byte) = blob.get_mut(3) {
            *byte ^= 0xFF;
        }
        fs::write(&exe_path, &blob)?;
        assert!(extract_verified_sfx_payload(&exe_path, &out_dir).is_err());

        let evil_exe = root.join("evil.exe");
        let mut evil_blob = b"MZ".to_vec();
        evil_blob.extend_from_slice(&pack_sfx_trailer(&[("../evil.exe", b"bad")])?);
        fs::write(&evil_exe, &evil_blob)?;
        assert!(extract_verified_sfx_payload(&evil_exe, &out_dir).is_err());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
