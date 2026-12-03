//! Material 3 24×24 vector SVG icons for the GPUI shell.
//! Embedded via [`IconAssets`] (`gpui::AssetSource`) and rendered with GPUI's native `svg()`.
//! No emoji and no placeholder squares.

#[cfg(feature = "gpui-shell")]
use gpui::{prelude::*, px, AssetSource, SharedString};
#[cfg(feature = "gpui-shell")]
use std::borrow::Cow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Glyph {
    Hex,
    Search,
    Bell,
    Gear,
    Folder,
    Chip,
    Shield,
    Play,
    Spark,
    Check,
    ChevronRight,
    Close,
}

impl Glyph {
    pub(crate) const ALL: &'static [Glyph] = &[
        Glyph::Hex,
        Glyph::Search,
        Glyph::Bell,
        Glyph::Gear,
        Glyph::Folder,
        Glyph::Chip,
        Glyph::Shield,
        Glyph::Play,
        Glyph::Spark,
        Glyph::Check,
        Glyph::ChevronRight,
        Glyph::Close,
    ];

    pub(crate) const fn asset_path(self) -> &'static str {
        match self {
            Glyph::Hex => "icons/hex.svg",
            Glyph::Search => "icons/search.svg",
            Glyph::Bell => "icons/bell.svg",
            Glyph::Gear => "icons/gear.svg",
            Glyph::Folder => "icons/folder.svg",
            Glyph::Chip => "icons/chip.svg",
            Glyph::Shield => "icons/shield.svg",
            Glyph::Play => "icons/play.svg",
            Glyph::Spark => "icons/spark.svg",
            Glyph::Check => "icons/check.svg",
            Glyph::ChevronRight => "icons/chevron_right.svg",
            Glyph::Close => "icons/close.svg",
        }
    }

    pub(crate) const fn svg_bytes(self) -> &'static [u8] {
        match self {
            Glyph::Hex => include_bytes!("../assets/icons/hex.svg"),
            Glyph::Search => include_bytes!("../assets/icons/search.svg"),
            Glyph::Bell => include_bytes!("../assets/icons/bell.svg"),
            Glyph::Gear => include_bytes!("../assets/icons/gear.svg"),
            Glyph::Folder => include_bytes!("../assets/icons/folder.svg"),
            Glyph::Chip => include_bytes!("../assets/icons/chip.svg"),
            Glyph::Shield => include_bytes!("../assets/icons/shield.svg"),
            Glyph::Play => include_bytes!("../assets/icons/play.svg"),
            Glyph::Spark => include_bytes!("../assets/icons/spark.svg"),
            Glyph::Check => include_bytes!("../assets/icons/check.svg"),
            Glyph::ChevronRight => include_bytes!("../assets/icons/chevron_right.svg"),
            Glyph::Close => include_bytes!("../assets/icons/close.svg"),
        }
    }
}

/// Embedded SVG asset source registered on `Application::new().with_assets(IconAssets)`.
#[cfg(feature = "gpui-shell")]
pub(crate) struct IconAssets;

#[cfg(feature = "gpui-shell")]
impl AssetSource for IconAssets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        for glyph in Glyph::ALL {
            if glyph.asset_path() == path {
                return Ok(Some(Cow::Borrowed(glyph.svg_bytes())));
            }
        }
        Ok(None)
    }

    fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
        let prefix = path.trim_end_matches('/');
        let items = Glyph::ALL
            .iter()
            .map(|g| g.asset_path())
            .filter(|p| prefix.is_empty() || p.starts_with(prefix))
            .map(SharedString::from)
            .collect();
        Ok(items)
    }
}

/// Render a 20px Material 3 vector SVG icon tinted with `color`.
#[cfg(feature = "gpui-shell")]
pub(crate) fn glyph(kind: Glyph, color: u32) -> gpui::AnyElement {
    glyph_sized(kind, crate::gpui_layout::DESKTOP_ICON, color)
}

/// Render a Material 3 vector SVG icon at `side`×`side` px tinted with `color`.
#[cfg(feature = "gpui-shell")]
pub(crate) fn glyph_sized(kind: Glyph, side: f32, color: u32) -> gpui::AnyElement {
    gpui::svg()
        .path(kind.asset_path())
        .size(px(side))
        .flex_none()
        .text_color(gpui::rgb(color))
        .into_any_element()
}

/// 24×24 geometric primitives mirroring `assets/icons/*.svg` for off-screen PNG verification.
#[cfg(test)]
pub(crate) enum IconShape {
    Polyline(&'static [(f32, f32)], bool),
    Circle { cx: f32, cy: f32, r: f32 },
    RoundedRect { x: f32, y: f32, w: f32, h: f32, r: f32 },
}

#[cfg(test)]
pub(crate) fn icon_shapes(kind: Glyph) -> Vec<IconShape> {
    match kind {
        Glyph::Hex => vec![
            IconShape::Polyline(
                &[
                    (12.0, 2.75),
                    (20.0, 7.375),
                    (20.0, 16.625),
                    (12.0, 21.25),
                    (4.0, 16.625),
                    (4.0, 7.375),
                ],
                true,
            ),
            IconShape::Polyline(
                &[(12.0, 8.0), (15.5, 12.0), (12.0, 16.0), (8.5, 12.0)],
                true,
            ),
        ],
        Glyph::Search => vec![
            IconShape::Circle { cx: 10.5, cy: 10.5, r: 6.0 },
            IconShape::Polyline(&[(15.0, 15.0), (20.25, 20.25)], false),
        ],
        Glyph::Bell => vec![
            IconShape::Polyline(
                &[
                    (12.0, 2.5),
                    (9.0, 3.3),
                    (6.8, 5.5),
                    (6.0, 8.5),
                    (5.6, 13.0),
                    (3.5, 16.5),
                    (20.5, 16.5),
                    (18.4, 13.0),
                    (18.0, 8.5),
                    (17.2, 5.5),
                    (15.0, 3.3),
                ],
                true,
            ),
            IconShape::Polyline(&[(10.0, 19.5), (11.0, 20.9), (13.0, 20.9), (14.0, 19.5)], false),
        ],
        Glyph::Gear => vec![
            IconShape::Circle { cx: 12.0, cy: 12.0, r: 3.0 },
            IconShape::Circle { cx: 12.0, cy: 12.0, r: 6.2 },
            IconShape::Polyline(&[(12.0, 2.75), (12.0, 5.5)], false),
            IconShape::Polyline(&[(12.0, 18.5), (12.0, 21.25)], false),
            IconShape::Polyline(&[(2.75, 12.0), (5.5, 12.0)], false),
            IconShape::Polyline(&[(18.5, 12.0), (21.25, 12.0)], false),
            IconShape::Polyline(&[(5.46, 5.46), (7.4, 7.4)], false),
            IconShape::Polyline(&[(16.6, 16.6), (18.54, 18.54)], false),
            IconShape::Polyline(&[(18.54, 5.46), (16.6, 7.4)], false),
            IconShape::Polyline(&[(7.4, 16.6), (5.46, 18.54)], false),
        ],
        Glyph::Folder => vec![IconShape::Polyline(
            &[
                (5.5, 4.5),
                (9.8, 4.5),
                (11.6, 6.5),
                (18.5, 6.5),
                (20.5, 8.5),
                (20.5, 17.5),
                (18.5, 19.5),
                (5.5, 19.5),
                (3.5, 17.5),
                (3.5, 6.5),
            ],
            true,
        )],
        Glyph::Chip => vec![
            IconShape::RoundedRect { x: 6.5, y: 6.5, w: 11.0, h: 11.0, r: 1.5 },
            IconShape::RoundedRect { x: 10.0, y: 10.0, w: 4.0, h: 4.0, r: 0.5 },
            IconShape::Polyline(&[(3.5, 9.0), (6.5, 9.0)], false),
            IconShape::Polyline(&[(3.5, 12.0), (6.5, 12.0)], false),
            IconShape::Polyline(&[(3.5, 15.0), (6.5, 15.0)], false),
            IconShape::Polyline(&[(17.5, 9.0), (20.5, 9.0)], false),
            IconShape::Polyline(&[(17.5, 12.0), (20.5, 12.0)], false),
            IconShape::Polyline(&[(17.5, 15.0), (20.5, 15.0)], false),
            IconShape::Polyline(&[(9.0, 3.5), (9.0, 6.5)], false),
            IconShape::Polyline(&[(12.0, 3.5), (12.0, 6.5)], false),
            IconShape::Polyline(&[(15.0, 3.5), (15.0, 6.5)], false),
            IconShape::Polyline(&[(9.0, 17.5), (9.0, 20.5)], false),
            IconShape::Polyline(&[(12.0, 17.5), (12.0, 20.5)], false),
            IconShape::Polyline(&[(15.0, 17.5), (15.0, 20.5)], false),
        ],
        Glyph::Shield => vec![IconShape::Polyline(
            &[
                (12.0, 2.75),
                (5.0, 5.75),
                (5.0, 11.25),
                (6.4, 15.6),
                (9.0, 19.0),
                (12.0, 21.25),
                (15.0, 19.0),
                (17.6, 15.6),
                (19.0, 11.25),
                (19.0, 5.75),
            ],
            true,
        )],
        Glyph::Play => vec![IconShape::Polyline(
            &[(7.5, 5.0), (19.25, 12.0), (7.5, 19.0)],
            true,
        )],
        Glyph::Spark => vec![IconShape::Polyline(
            &[
                (12.0, 2.75),
                (13.2, 8.2),
                (15.8, 10.8),
                (21.25, 12.0),
                (15.8, 13.2),
                (13.2, 15.8),
                (12.0, 21.25),
                (10.8, 15.8),
                (8.2, 13.2),
                (2.75, 12.0),
                (8.2, 10.8),
                (10.8, 8.2),
            ],
            true,
        )],
        Glyph::Check => vec![IconShape::Polyline(
            &[(5.0, 12.5), (9.75, 17.25), (19.0, 7.5)],
            false,
        )],
        Glyph::ChevronRight => vec![IconShape::Polyline(
            &[(9.25, 6.5), (14.75, 12.0), (9.25, 17.5)],
            false,
        )],
        Glyph::Close => vec![
            IconShape::Polyline(&[(6.5, 6.5), (17.5, 17.5)], false),
            IconShape::Polyline(&[(17.5, 6.5), (6.5, 17.5)], false),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpui_icon_strokes_build() {
        for kind in Glyph::ALL {
            let bytes = kind.svg_bytes();
            let text = std::str::from_utf8(bytes).expect("svg utf8");
            assert!(text.contains("<svg"), "{kind:?}");
            assert!(text.contains("viewBox=\"0 0 24 24\""), "{kind:?}");
            assert!(text.contains("stroke=\"#000000\""), "{kind:?}");
            assert!(!icon_shapes(*kind).is_empty(), "{kind:?}");
        }
        #[cfg(feature = "gpui-shell")]
        {
            let assets = IconAssets;
            for kind in Glyph::ALL {
                let loaded = assets.load(kind.asset_path()).unwrap();
                assert!(loaded.is_some(), "missing asset {}", kind.asset_path());
            }
            let listed = assets.list("icons").unwrap();
            assert_eq!(listed.len(), Glyph::ALL.len());
        }
    }
}
