pub mod ab_common {
    use memmap2::Mmap;
    use object::macho;
    use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64, MachOFile64};
    use object::{Architecture, Endianness, FileKind, Object, ObjectSection};
    use std::fs::File;

    pub struct LoadedText {
        pub mmap: Mmap,
        pub slice_offset: usize,
        pub text_offset: usize,
        pub text_len: usize,
        pub text_va: u64,
        pub is_arm64e: bool,
    }

    impl LoadedText {
        #[inline]
        pub fn text_bytes(&self) -> &[u8] {
            let start = self.slice_offset + self.text_offset;
            &self.mmap[start..start + self.text_len]
        }
    }

    pub fn load_arm64_text(path: &str) -> Result<LoadedText, String> {
        let file = File::open(path).map_err(|e| format!("open {path}: {e}"))?;
        let mmap = unsafe { Mmap::map(&file) }.map_err(|e| format!("mmap {path}: {e}"))?;
        #[cfg(unix)]
        let _ = mmap.advise(memmap2::Advice::WillNeed);

        let raw: &[u8] = &mmap;
        let kind = FileKind::parse(raw).map_err(|e| format!("kind: {e}"))?;
        let (slice_offset, slice_len, is_arm64e) = match kind {
            FileKind::MachOFat32 => {
                let fat = MachOFatFile32::parse(raw).map_err(|e| format!("fat32: {e}"))?;
                let arch = fat
                    .arches()
                    .iter()
                    .find(|a| a.architecture() == Architecture::Aarch64)
                    .ok_or_else(|| "no arm64 slice in FAT32".to_string())?;
                let (off, sz) = arch.file_range();
                let arm64e = (arch.cpusubtype().0 & 0xff) == macho::CPU_SUBTYPE_ARM64E.0;
                (off as usize, sz as usize, arm64e)
            }
            FileKind::MachOFat64 => {
                let fat = MachOFatFile64::parse(raw).map_err(|e| format!("fat64: {e}"))?;
                let arch = fat
                    .arches()
                    .iter()
                    .find(|a| a.architecture() == Architecture::Aarch64)
                    .ok_or_else(|| "no arm64 slice in FAT64".to_string())?;
                let (off, sz) = arch.file_range();
                let arm64e = (arch.cpusubtype().0 & 0xff) == macho::CPU_SUBTYPE_ARM64E.0;
                (off as usize, sz as usize, arm64e)
            }
            FileKind::MachO64 => {
                let macho = MachOFile64::<Endianness>::parse(raw)
                    .map_err(|e| format!("macho64: {e}"))?;
                let arm64e = (macho.macho_header().cpusubtype.get(macho.endian()).0 & 0xff)
                    == macho::CPU_SUBTYPE_ARM64E.0;
                (0usize, raw.len(), arm64e)
            }
            other => return Err(format!("unsupported file kind for A/B bench: {other:?}")),
        };

        let slice = &raw[slice_offset..slice_offset + slice_len];
        let macho =
            MachOFile64::<Endianness>::parse(slice).map_err(|e| format!("macho parse: {e}"))?;
        let text = macho
            .section_by_name("__text")
            .ok_or_else(|| "missing __text section".to_string())?;
        let (off, sz) = text
            .file_range()
            .ok_or_else(|| "__text has no file range".to_string())?;
        let text_va = text.address();
        Ok(LoadedText {
            mmap,
            slice_offset,
            text_offset: off as usize,
            text_len: sz as usize,
            text_va,
            is_arm64e,
        })
    }

    pub fn median(vals: &mut [f64]) -> f64 {
        vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let mid = vals.len() / 2;
        if vals.len() % 2 == 0 {
            (vals[mid - 1] + vals[mid]) * 0.5
        } else {
            vals[mid]
        }
    }
}

#[cfg(feature = "full")]
pub mod index;
#[cfg(feature = "full")]
pub mod ir;
#[cfg(feature = "full")]
pub mod lift_arm64;
#[cfg(feature = "full")]
pub mod lift_x86_64;
#[cfg(feature = "full")]
pub mod loader;
#[cfg(feature = "full")]
pub mod structure;
