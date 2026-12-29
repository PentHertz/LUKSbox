// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Penthertz <https://penthertz.com> (https://x.com/PentHertz)

//! CJK / wide-Unicode fallback fonts (issue #28, "additional issue").
//!
//! egui's bundled fonts cover Latin, Cyrillic, Greek, and emoji but no
//! CJK, so a vault or file name containing e.g. Chinese characters
//! rendered as empty boxes. We can't bundle a CJK font (the smallest
//! usable ones are ~15 MB and would triple the binary), but every
//! desktop OS ships one, so at startup we append the first system
//! fonts we can read to the END of egui's fallback chains: Latin
//! rendering is untouched, and glyphs egui's own fonts lack fall
//! through to the system font.
//!
//! Everything here is best-effort: a missing file, a locked-down
//! fonts directory, or an unparseable font must never stop the GUI
//! from starting - worst case the boxes stay.

use std::sync::Arc;

/// One candidate system font: a short stable egui font name, the file
/// to read, and which face of a .ttc collection to use.
struct Candidate {
    name: &'static str,
    path: std::path::PathBuf,
    index: u32,
}

/// Windows: Microsoft YaHei (simplified Chinese + kana + Latin,
/// ships since Vista - covers the report in issue #28) plus Malgun
/// Gothic (Korean hangul, which YaHei lacks). Traditional-Chinese and
/// Japanese text falls back to YaHei's unified-ideograph glyphs.
#[cfg(target_os = "windows")]
fn candidates() -> Vec<Candidate> {
    let fonts_dir = std::path::PathBuf::from(
        std::env::var_os("WINDIR").unwrap_or_else(|| "C:\\Windows".into()),
    )
    .join("Fonts");
    vec![
        Candidate {
            name: "sys-cjk",
            path: fonts_dir.join("msyh.ttc"),
            index: 0,
        },
        Candidate {
            name: "sys-hangul",
            path: fonts_dir.join("malgun.ttf"),
            index: 0,
        },
    ]
}

/// macOS: a Chinese font, Hiragino Sans (kana) and Apple SD Gothic Neo
/// (hangul). macOS 15 removed PingFang from /System/Library/Fonts (it is
/// now a downloadable asset, and the copy the OS keeps for itself has a
/// private outline format), so the fonts that stayed there follow it:
/// Hiragino Sans GB, then Heiti SC (issue #42). The first usable
/// "sys-cjk" wins.
#[cfg(any(target_os = "macos", test))]
fn macos_candidates() -> Vec<Candidate> {
    let sys = std::path::Path::new("/System/Library/Fonts");
    [
        ("sys-cjk", "PingFang.ttc", 0),
        ("sys-cjk", "Hiragino Sans GB.ttc", 0),
        // Face 0 is Heiti TC, face 1 Heiti SC.
        ("sys-cjk", "STHeiti Light.ttc", 1),
        ("sys-cjk", "STHeiti Medium.ttc", 1),
        ("sys-cjk", "Supplemental/Arial Unicode.ttf", 0),
        ("sys-kana", "ヒラギノ角ゴシック W3.ttc", 0),
        ("sys-hangul", "AppleSDGothicNeo.ttc", 0),
    ]
    .into_iter()
    .map(|(name, file, index)| Candidate {
        name,
        path: sys.join(file),
        index,
    })
    .collect()
}

#[cfg(target_os = "macos")]
fn candidates() -> Vec<Candidate> {
    macos_candidates()
}

/// Linux/BSD: Noto Sans CJK under its common distro paths, then
/// WenQuanYi Zen Hei. Each Noto CJK face carries the full pan-CJK
/// repertoire (ideographs + kana + hangul; the faces differ only in
/// regional glyph variants), so face index 0 is fine and the first
/// hit is enough.
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn candidates() -> Vec<Candidate> {
    [
        // Debian / Ubuntu
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        // Arch
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        // Fedora (variable-font packaging)
        "/usr/share/fonts/google-noto-sans-cjk-vf-fonts/NotoSansCJK-VF.ttc",
        "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
        // openSUSE
        "/usr/share/fonts/truetype/NotoSansCJK-Regular.ttc",
        // WenQuanYi (Debian/Ubuntu path)
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    ]
    .iter()
    .map(|p| Candidate {
        name: "sys-cjk",
        path: std::path::PathBuf::from(p),
        index: 0,
    })
    .collect()
}

/// True iff face `index` of `bytes` is a TTF/OTF/TTC face with outlines
/// epaint can draw. epaint PANICS on a font it cannot parse (or a face
/// index out of range), and a face with only Apple's private `hvgl`
/// outlines would load but draw nothing, keeping a usable candidate
/// from being tried.
fn is_usable_face(bytes: &[u8], index: u32) -> bool {
    fn be_u32(bytes: &[u8], at: usize) -> Option<usize> {
        let b = bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_be_bytes(b.try_into().ok()?) as usize)
    }
    fn check(bytes: &[u8], index: usize) -> Option<bool> {
        let face = if bytes.get(..4)? == b"ttcf" {
            if index >= be_u32(bytes, 8)? {
                return Some(false);
            }
            be_u32(bytes, 12 + index.checked_mul(4)?)?
        } else if index == 0 {
            0
        } else {
            return Some(false);
        };
        let header = bytes.get(face..face.checked_add(12)?)?;
        if !matches!(&header[..4], b"\x00\x01\x00\x00" | b"OTTO" | b"true") {
            return Some(false);
        }
        let tables = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let records = bytes.get(face + 12..(face + 12).checked_add(tables * 16)?)?;
        Some(
            records
                .chunks_exact(16)
                .any(|r| matches!(&r[..4], b"glyf" | b"CFF " | b"CFF2")),
        )
    }
    check(bytes, index as usize).unwrap_or(false)
}

/// Append whichever candidate system fonts exist to egui's fallback
/// chains (proportional + monospace). Call once at startup, before the
/// first frame.
pub fn install_unicode_fallbacks(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let mut installed = false;
    for cand in candidates() {
        // Candidates may share a `name` (alternatives for the same
        // script); keep only the first that loads.
        if fonts.font_data.contains_key(cand.name) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&cand.path) else {
            continue;
        };
        if !is_usable_face(&bytes, cand.index) {
            continue;
        }
        let mut data = egui::FontData::from_owned(bytes);
        data.index = cand.index;
        fonts.font_data.insert(cand.name.to_owned(), Arc::new(data));
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            fonts
                .families
                .entry(family)
                .or_default()
                .push(cand.name.to_owned());
        }
        installed = true;
    }
    if installed {
        ctx.set_fonts(fonts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The headers of a font face with a single table.
    fn face(table: &[u8; 4]) -> Vec<u8> {
        let mut f = b"\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
        f.extend_from_slice(table);
        f.extend_from_slice(&[0; 12]);
        f
    }

    fn collection(faces: &[&[u8; 4]]) -> Vec<u8> {
        let mut f = b"ttcf\x00\x01\x00\x00".to_vec();
        f.extend_from_slice(&(faces.len() as u32).to_be_bytes());
        let start = 12 + faces.len() * 4;
        for i in 0..faces.len() {
            f.extend_from_slice(&((start + i * 28) as u32).to_be_bytes());
        }
        for table in faces {
            f.extend(face(table));
        }
        f
    }

    #[test]
    fn only_faces_with_drawable_outlines_are_used() {
        assert!(is_usable_face(&face(b"glyf"), 0));
        assert!(!is_usable_face(&face(b"glyf"), 1));
        assert!(!is_usable_face(&face(b"hvgl"), 0));

        let ttc = collection(&[b"hvgl", b"CFF "]);
        assert!(!is_usable_face(&ttc, 0));
        assert!(is_usable_face(&ttc, 1));
        assert!(!is_usable_face(&ttc, 2));
    }

    #[test]
    fn truncated_or_foreign_files_are_refused() {
        let ttc = collection(&[b"glyf"]);
        for len in 0..ttc.len() {
            assert!(!is_usable_face(&ttc[..len], 0), "{len} bytes");
        }
        assert!(!is_usable_face(b"not a font at all", 0));
        assert!(!is_usable_face(
            b"ttcf\x00\x01\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff",
            0
        ));
    }

    /// egui's own fonts must pass the check: it guards real files, not
    /// only the synthetic ones above.
    #[test]
    fn real_fonts_are_usable() {
        for (name, data) in egui::FontDefinitions::default().font_data {
            assert!(is_usable_face(&data.font, data.index), "{name}");
        }
    }

    /// Issue #42: macOS 15 and later have no PingFang.ttc.
    #[test]
    fn macos_has_chinese_fonts_besides_pingfang() {
        let others = macos_candidates()
            .into_iter()
            .filter(|c| c.name == "sys-cjk" && !c.path.ends_with("PingFang.ttc"))
            .count();
        assert!(others >= 2);
    }
}
