#![forbid(unsafe_code)]

use std::env;
use std::error::Error;
use std::fs;
use std::io;
use std::path::PathBuf;

const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const LANG_EN_US: u32 = 0x0409;
const SUBDIR_FLAG: u32 = 0x8000_0000;

struct IconEntry<'a> {
    width: u8,
    height: u8,
    color_count: u8,
    reserved: u8,
    planes: u16,
    bit_count: u16,
    data: &'a [u8],
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    <[u8; 2]>::try_from(slice).ok().map(u16::from_le_bytes)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    <[u8; 4]>::try_from(slice).ok().map(u32::from_le_bytes)
}

fn parse_ico(bytes: &[u8]) -> io::Result<Vec<IconEntry<'_>>> {
    let reserved = read_u16_le(bytes, 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ICO header"))?;
    let kind = read_u16_le(bytes, 2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ICO type"))?;
    let count = usize::from(
        read_u16_le(bytes, 4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ICO count"))?,
    );
    if reserved != 0 || kind != 1 || count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ICO header",
        ));
    }
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let base = 6usize
            .checked_add(index.checked_mul(16).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "ICO directory overflow")
            })?)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ICO directory overflow"))?;
        let width = *bytes
            .get(base)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ICO entry"))?;
        let height = *bytes
            .get(base + 1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ICO entry"))?;
        let color_count = *bytes
            .get(base + 2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ICO entry"))?;
        let entry_reserved = *bytes
            .get(base + 3)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ICO entry"))?;
        let planes = read_u16_le(bytes, base + 4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ICO planes"))?;
        let bit_count = read_u16_le(bytes, base + 6)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ICO bpp"))?;
        let size = usize::try_from(
            read_u32_le(bytes, base + 8)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ICO size"))?,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ICO size overflow"))?;
        let offset =
            usize::try_from(read_u32_le(bytes, base + 12).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "truncated ICO offset")
            })?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ICO offset overflow"))?;
        let end = offset
            .checked_add(size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ICO slice overflow"))?;
        let data = bytes
            .get(offset..end)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ICO data out of bounds"))?;
        entries.push(IconEntry {
            width,
            height,
            color_count,
            reserved: entry_reserved,
            planes,
            bit_count,
            data,
        });
    }
    Ok(entries)
}

fn push_dir_header(out: &mut Vec<u8>, id_entries: u16) {
    out.extend_from_slice(&[0u8; 14]);
    out.extend_from_slice(&id_entries.to_le_bytes());
}

fn push_dir_entry(out: &mut Vec<u8>, id: u32, target: u32) {
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&target.to_le_bytes());
}

fn pad4(out: &mut Vec<u8>) {
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn build_group_icon_blob(entries: &[IconEntry<'_>]) -> io::Result<Vec<u8>> {
    let count = u16::try_from(entries.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too many icon entries"))?;
    let mut blob = Vec::with_capacity(6 + entries.len() * 14);
    blob.extend_from_slice(&0u16.to_le_bytes());
    blob.extend_from_slice(&1u16.to_le_bytes());
    blob.extend_from_slice(&count.to_le_bytes());
    for (idx, entry) in entries.iter().enumerate() {
        let icon_id = u16::try_from(idx + 1)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "icon ID overflow"))?;
        let size = u32::try_from(entry.data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "icon blob too large"))?;
        blob.push(entry.width);
        blob.push(entry.height);
        blob.push(entry.color_count);
        blob.push(entry.reserved);
        blob.extend_from_slice(&entry.planes.to_le_bytes());
        blob.extend_from_slice(&entry.bit_count.to_le_bytes());
        blob.extend_from_slice(&size.to_le_bytes());
        blob.extend_from_slice(&icon_id.to_le_bytes());
    }
    Ok(blob)
}

fn build_rsrc_section(entries: &[IconEntry<'_>]) -> io::Result<(Vec<u8>, Vec<u32>)> {
    let n = entries.len();
    let n_u16 = u16::try_from(n)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too many icon entries"))?;
    let group_blob = build_group_icon_blob(entries)?;

    let root_size = 16 + 2 * 8;
    let type_icon_off = root_size;
    let type_icon_size = 16 + n * 8;
    let type_group_off = type_icon_off + type_icon_size;
    let type_group_size = 16 + 8;
    let lang_icon_base = type_group_off + type_group_size;
    let lang_dir_size = 16 + 8;
    let lang_group_off = lang_icon_base + n * lang_dir_size;
    let data_entry_base = lang_group_off + lang_dir_size;
    let data_entry_group_off = data_entry_base + n * 16;
    let mut payload_cursor = data_entry_group_off + 16;

    let mut payload_offsets = Vec::with_capacity(n + 1);
    for entry in entries {
        payload_offsets.push(payload_cursor);
        payload_cursor += entry.data.len();
        payload_cursor = (payload_cursor + 3) & !3;
    }
    let group_payload_off = payload_cursor;

    let mut rsrc = Vec::with_capacity(group_payload_off + group_blob.len() + 4);
    push_dir_header(&mut rsrc, 2);
    push_dir_entry(&mut rsrc, RT_ICON, SUBDIR_FLAG | type_icon_off as u32);
    push_dir_entry(
        &mut rsrc,
        RT_GROUP_ICON,
        SUBDIR_FLAG | type_group_off as u32,
    );

    push_dir_header(&mut rsrc, n_u16);
    for idx in 0..n {
        let lang_off = lang_icon_base + idx * lang_dir_size;
        push_dir_entry(&mut rsrc, (idx + 1) as u32, SUBDIR_FLAG | lang_off as u32);
    }

    push_dir_header(&mut rsrc, 1);
    push_dir_entry(&mut rsrc, 1, SUBDIR_FLAG | lang_group_off as u32);

    for idx in 0..n {
        push_dir_header(&mut rsrc, 1);
        let entry_off = data_entry_base + idx * 16;
        push_dir_entry(&mut rsrc, LANG_EN_US, entry_off as u32);
    }

    push_dir_header(&mut rsrc, 1);
    push_dir_entry(&mut rsrc, LANG_EN_US, data_entry_group_off as u32);

    let mut relocs = Vec::with_capacity(n + 1);
    for (entry, payload_off) in entries.iter().zip(payload_offsets.iter()) {
        let reloc_va = u32::try_from(rsrc.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "rsrc offset overflow"))?;
        let data_off = u32::try_from(*payload_off)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "payload offset overflow"))?;
        let data_len = u32::try_from(entry.data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "payload size overflow"))?;
        relocs.push(reloc_va);
        rsrc.extend_from_slice(&data_off.to_le_bytes());
        rsrc.extend_from_slice(&data_len.to_le_bytes());
        rsrc.extend_from_slice(&[0u8; 8]);
    }

    let group_reloc_va = u32::try_from(rsrc.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "rsrc offset overflow"))?;
    let group_off_u32 = u32::try_from(group_payload_off)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "group offset overflow"))?;
    let group_len_u32 = u32::try_from(group_blob.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "group size overflow"))?;
    relocs.push(group_reloc_va);
    rsrc.extend_from_slice(&group_off_u32.to_le_bytes());
    rsrc.extend_from_slice(&group_len_u32.to_le_bytes());
    rsrc.extend_from_slice(&[0u8; 8]);

    for entry in entries {
        rsrc.extend_from_slice(entry.data);
        pad4(&mut rsrc);
    }
    rsrc.extend_from_slice(&group_blob);
    pad4(&mut rsrc);
    Ok((rsrc, relocs))
}

fn build_coff_object(
    machine: u16,
    reloc_type: u16,
    rsrc: &[u8],
    relocs: &[u32],
) -> io::Result<Vec<u8>> {
    let raw_data_off = 60u32;
    let rsrc_len = u32::try_from(rsrc.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "rsrc section too large"))?;
    let reloc_count = u16::try_from(relocs.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too many relocations"))?;
    let reloc_off = raw_data_off
        .checked_add(rsrc_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "COFF offset overflow"))?;
    let symtab_off = reloc_off
        .checked_add(u32::from(reloc_count) * 10)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "COFF symtab overflow"))?;

    let mut obj = Vec::with_capacity(symtab_off as usize + 22);
    // IMAGE_FILE_HEADER (20 bytes)
    obj.extend_from_slice(&machine.to_le_bytes());
    obj.extend_from_slice(&1u16.to_le_bytes());
    obj.extend_from_slice(&0u32.to_le_bytes());
    obj.extend_from_slice(&symtab_off.to_le_bytes());
    obj.extend_from_slice(&1u32.to_le_bytes());
    obj.extend_from_slice(&0u16.to_le_bytes());
    obj.extend_from_slice(&0u16.to_le_bytes());

    // IMAGE_SECTION_HEADER (40 bytes)
    obj.extend_from_slice(b".rsrc\0\0\0");
    obj.extend_from_slice(&0u32.to_le_bytes());
    obj.extend_from_slice(&0u32.to_le_bytes());
    obj.extend_from_slice(&rsrc_len.to_le_bytes());
    obj.extend_from_slice(&raw_data_off.to_le_bytes());
    obj.extend_from_slice(&reloc_off.to_le_bytes());
    obj.extend_from_slice(&0u32.to_le_bytes());
    obj.extend_from_slice(&reloc_count.to_le_bytes());
    obj.extend_from_slice(&0u16.to_le_bytes());
    obj.extend_from_slice(&0x4000_0040u32.to_le_bytes());

    obj.extend_from_slice(rsrc);

    for &va in relocs {
        obj.extend_from_slice(&va.to_le_bytes());
        obj.extend_from_slice(&0u32.to_le_bytes());
        obj.extend_from_slice(&reloc_type.to_le_bytes());
    }

    // Symbol 0: .rsrc section symbol (IMAGE_SYM_CLASS_STATIC = 3)
    obj.extend_from_slice(b".rsrc\0\0\0");
    obj.extend_from_slice(&0u32.to_le_bytes());
    obj.extend_from_slice(&1i16.to_le_bytes());
    obj.extend_from_slice(&0u16.to_le_bytes());
    obj.push(3u8);
    obj.push(0u8);

    // Empty COFF string table (4-byte length prefix)
    obj.extend_from_slice(&4u32.to_le_bytes());
    Ok(obj)
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=assets/kablo.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }
    let (machine, reloc_type) = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => (0x8664u16, 0x0003u16),
        Ok("x86") => (0x014cu16, 0x0007u16),
        Ok("aarch64") => (0xaa64u16, 0x0002u16),
        _ => return Ok(()),
    };
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let ico_bytes = fs::read(manifest_dir.join("assets/kablo.ico"))?;
    let entries = parse_ico(&ico_bytes)?;
    let (rsrc, relocs) = build_rsrc_section(&entries)?;
    let coff = build_coff_object(machine, reloc_type, &rsrc, &relocs)?;
    let obj_path = out_dir.join("kablo_icon.o");
    fs::write(&obj_path, coff)?;
    println!("cargo:rustc-link-arg-bin=kablo-gui={}", obj_path.display());
    Ok(())
}
