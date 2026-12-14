use eframe::egui;

const ICON_SIZE: u32 = 32;
const ICON_RGBA: &[u8] = include_bytes!("../assets/kablo-32.rgba");

pub(crate) fn window_icon() -> egui::IconData {
    egui::IconData {
        rgba: ICON_RGBA.to_vec(),
        width: ICON_SIZE,
        height: ICON_SIZE,
    }
}

pub(crate) fn logo_color_image() -> egui::ColorImage {
    egui::ColorImage::from_rgba_unmultiplied([ICON_SIZE as usize, ICON_SIZE as usize], ICON_RGBA)
}

#[cfg(target_os = "windows")]
pub(crate) fn tray_icon_rgba() -> (Vec<u8>, u32, u32) {
    (ICON_RGBA.to_vec(), ICON_SIZE, ICON_SIZE)
}

#[cfg(target_os = "linux")]
pub(crate) fn tray_icon_argb() -> (Vec<u8>, u32, u32) {
    let mut data = ICON_RGBA.to_vec();
    for pixel in data.chunks_exact_mut(4) {
        pixel.rotate_right(1);
    }
    (data, ICON_SIZE, ICON_SIZE)
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn linux_tray_icon_converts_rgba_to_argb() {
        let (data, width, height) = tray_icon_argb();
        assert_eq!((width, height), (ICON_SIZE, ICON_SIZE));
        assert_eq!(data.len(), ICON_RGBA.len());
        for (rgba, argb) in ICON_RGBA.chunks_exact(4).zip(data.chunks_exact(4)) {
            assert_eq!(argb, &[rgba[3], rgba[0], rgba[1], rgba[2]]);
        }
    }
}
