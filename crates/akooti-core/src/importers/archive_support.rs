use std::io::{Cursor, Read};

use zeroize::Zeroizing;

use super::error::ImportError;

/// Maximum uncompressed size read from one archive entry (64 MiB), preventing zip bombs.
const MAX_ARCHIVE_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) fn read_zip_entry(
    bytes: &[u8],
    suffix: &str,
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
    let mut selected = None;
    for index in 0..archive.len() {
        let entry = archive.by_index(index)?;
        if entry.name()?.to_ascii_lowercase().ends_with(suffix) {
            selected = Some(index);
            break;
        }
    }
    let index = selected.ok_or(ImportError::CorruptSource)?;
    let entry = archive.by_index(index)?;
    let mut output = Zeroizing::new(Vec::new());
    entry
        .take(MAX_ARCHIVE_ENTRY_BYTES + 1)
        .read_to_end(output.as_mut())?;
    if output.len() as u64 > MAX_ARCHIVE_ENTRY_BYTES {
        return Err(ImportError::CorruptSource);
    }
    Ok(output)
}
