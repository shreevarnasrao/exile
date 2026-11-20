//! The real icons of apps, as RGBA pixels, for the app rows and the Add apps picker. Windows
//! reads the icon inside the program file; Linux reads the PNG the app's menu entry names
//! from the icon theme. An app with no readable icon shows its first letter instead.
// Windows reads no theme PNG; the tests run the PNG half everywhere.
#![cfg_attr(windows, allow(dead_code))]

/// One icon: `w` by `h` pixels, 4 bytes each (red, green, blue, alpha).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Icon {
    pub w: u32,
    pub h: u32,
    pub rgba: Vec<u8>,
}

/// The icon of a program file.
#[cfg(windows)]
pub fn of_file(path: &str) -> Option<Icon> {
    windows::of_file(path)
}

#[cfg(not(windows))]
pub fn of_file(_path: &str) -> Option<Icon> {
    None
}

/// The icon a Linux menu entry names: an absolute PNG path, or a name looked up in the
/// hicolor theme and the pixmaps folder, the sizes nearest 48 px first.
pub fn of_theme_name(name: &str, roots: &[std::path::PathBuf]) -> Option<Icon> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    if name.starts_with('/') {
        return name.ends_with(".png").then(|| read_png(name)).flatten();
    }
    for root in roots {
        for size in ["48x48", "64x64", "32x32", "128x128", "256x256"] {
            let p = root
                .join("icons/hicolor")
                .join(size)
                .join("apps")
                .join(format!("{name}.png"));
            if let Some(i) = p.to_str().and_then(read_png) {
                return Some(i);
            }
        }
        let p = root.join("pixmaps").join(format!("{name}.png"));
        if let Some(i) = p.to_str().and_then(read_png) {
            return Some(i);
        }
    }
    None
}

/// A PNG file as 8-bit RGBA, or `None` when it cannot be read or is larger than 512 px.
pub fn read_png(path: &str) -> Option<Icon> {
    let file = std::fs::File::open(path).ok()?;
    let mut dec = png::Decoder::new(std::io::BufReader::new(file));
    dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = dec.read_info().ok()?;
    let (w, h) = (reader.info().width, reader.info().height);
    if w == 0 || h == 0 || w > 512 || h > 512 {
        return None;
    }
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let frame = reader.next_frame(&mut buf).ok()?;
    let data = &buf[..frame.buffer_size()];
    let rgba: Vec<u8> = match frame.color_type {
        png::ColorType::Rgba => data.to_vec(),
        png::ColorType::Rgb => data
            .chunks(3)
            .flat_map(|p| [p[0], p[1], p[2], 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => data
            .chunks(2)
            .flat_map(|p| [p[0], p[0], p[0], p[1]])
            .collect(),
        png::ColorType::Grayscale => data.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    (rgba.len() == (w * h * 4) as usize).then_some(Icon { w, h, rgba })
}

#[cfg(windows)]
mod windows {
    use super::Icon;
    use std::ffi::c_void;
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
    };
    use windows_sys::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
    use windows_sys::Win32::UI::Shell::{
        SHDefExtractIconW, SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

    pub fn of_file(path: &str) -> Option<Icon> {
        let w: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        // SAFETY: the shell needs COM on this thread; a second call on the same thread only
        // answers that it is already set up.
        unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as _) };
        let mut large: HICON = std::ptr::null_mut();
        // SAFETY: w is NUL-terminated; large receives an icon this function destroys. The size
        // asks for 48 px, so a high-DPI screen does not show a stretched 32 px icon.
        let rc =
            unsafe { SHDefExtractIconW(w.as_ptr(), 0, 0, &mut large, std::ptr::null_mut(), 48) };
        if rc != 0 || large.is_null() {
            // SAFETY: SHFILEINFOW is plain data; the shell fills hIcon, destroyed below.
            let mut info: SHFILEINFOW = unsafe { std::mem::zeroed() };
            let got = unsafe {
                SHGetFileInfoW(
                    w.as_ptr(),
                    0,
                    &mut info,
                    std::mem::size_of::<SHFILEINFOW>() as u32,
                    SHGFI_ICON | SHGFI_LARGEICON,
                )
            };
            if got == 0 || info.hIcon.is_null() {
                return None;
            }
            large = info.hIcon;
        }
        let out = pixels(large);
        // SAFETY: large came from the shell and is destroyed once.
        unsafe { DestroyIcon(large) };
        out
    }

    /// The pixels of one icon handle, top row first.
    fn pixels(h: HICON) -> Option<Icon> {
        // SAFETY: plain data, filled by GetIconInfo; both bitmaps are deleted below.
        let mut ii: ICONINFO = unsafe { std::mem::zeroed() };
        if unsafe { GetIconInfo(h, &mut ii) } == 0 {
            return None;
        }
        let result = (|| {
            if ii.hbmColor.is_null() {
                return None;
            }
            // SAFETY: BITMAP is plain data, sized for GetObjectW.
            let mut bm: BITMAP = unsafe { std::mem::zeroed() };
            let n = unsafe {
                GetObjectW(
                    ii.hbmColor,
                    std::mem::size_of::<BITMAP>() as i32,
                    (&mut bm as *mut BITMAP).cast::<c_void>(),
                )
            };
            let (w, hh) = (bm.bmWidth, bm.bmHeight);
            if n == 0 || w <= 0 || hh <= 0 || w > 256 || hh > 256 {
                return None;
            }
            let read = |bmp| -> Option<Vec<u8>> {
                // SAFETY: a memory DC, deleted below; the header asks for 32-bit rows, top
                // first, and buf holds them all.
                let dc = unsafe { CreateCompatibleDC(std::ptr::null_mut()) };
                let mut bi: BITMAPINFO = unsafe { std::mem::zeroed() };
                bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
                bi.bmiHeader.biWidth = w;
                bi.bmiHeader.biHeight = -hh;
                bi.bmiHeader.biPlanes = 1;
                bi.bmiHeader.biBitCount = 32;
                bi.bmiHeader.biCompression = BI_RGB;
                let mut buf = vec![0u8; (w * hh * 4) as usize];
                let lines = unsafe {
                    GetDIBits(
                        dc,
                        bmp,
                        0,
                        hh as u32,
                        buf.as_mut_ptr().cast(),
                        &mut bi,
                        DIB_RGB_COLORS,
                    )
                };
                unsafe { DeleteDC(dc) };
                (lines == hh).then_some(buf)
            };
            let mut px = read(ii.hbmColor)?;
            // An old icon has no alpha: its mask says which pixels show.
            if px.chunks(4).all(|p| p[3] == 0) {
                let mask = if ii.hbmMask.is_null() {
                    None
                } else {
                    read(ii.hbmMask)
                };
                for (i, p) in px.chunks_mut(4).enumerate() {
                    let hidden = mask.as_ref().is_some_and(|m| m[i * 4] != 0);
                    p[3] = if hidden { 0 } else { 255 };
                }
            }
            for p in px.chunks_mut(4) {
                p.swap(0, 2);
            }
            Some(Icon {
                w: w as u32,
                h: hh as u32,
                rgba: px,
            })
        })();
        // SAFETY: the bitmaps came from GetIconInfo and are deleted once.
        unsafe {
            if !ii.hbmColor.is_null() {
                DeleteObject(ii.hbmColor);
            }
            if !ii.hbmMask.is_null() {
                DeleteObject(ii.hbmMask);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_png(path: &std::path::Path, color: png::ColorType, data: &[u8], w: u32, h: u32) {
        let f = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
        let mut e = png::Encoder::new(f, w, h);
        e.set_color(color);
        e.set_depth(png::BitDepth::Eight);
        e.write_header().unwrap().write_image_data(data).unwrap();
    }

    #[test]
    fn a_theme_icon_is_found_by_name_and_read_as_rgba() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("icons/hicolor/48x48/apps");
        std::fs::create_dir_all(&dir).unwrap();
        write_png(
            &dir.join("firefox.png"),
            png::ColorType::Rgb,
            &[10, 20, 30, 40, 50, 60],
            2,
            1,
        );
        let icon = of_theme_name("firefox", &[root.path().to_path_buf()]).unwrap();
        assert_eq!((icon.w, icon.h), (2, 1));
        assert_eq!(icon.rgba, vec![10, 20, 30, 255, 40, 50, 60, 255]);
        assert_eq!(of_theme_name("missing", &[root.path().to_path_buf()]), None);
        assert_eq!(of_theme_name("", &[root.path().to_path_buf()]), None);
    }

    #[test]
    fn a_broken_png_gives_no_icon() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bad.png");
        std::fs::write(&p, b"not a png").unwrap();
        assert_eq!(read_png(p.to_str().unwrap()), None);
    }
}
