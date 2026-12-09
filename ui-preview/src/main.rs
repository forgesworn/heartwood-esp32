// ui-preview: render representative device screens to PNG at each board's panel
// size, so the responsive layout AND colour can be checked without hardware.
//
// Shares firmware/src/layout.rs and firmware/src/palette.rs verbatim (via
// #[path]) so the preview cannot drift from the firmware's geometry or colours.
// The draw functions below mirror the corresponding firmware screens in
// oled.rs, expressed through `Layout` + the semantic palette — i.e. this is the
// design those screens are being converted to.

#[path = "../../firmware/src/layout.rs"]
mod layout;
#[path = "../../firmware/src/palette.rs"]
mod palette;
// The colour panels' one-byte-a-pixel framebuffer codec; included so its tests
// (every palette colour exact, flip order) run in the ui-preview CI job.
#[path = "../../firmware/src/pixel8.rs"]
mod pixel8;
#[path = "../../firmware/src/bigtext.rs"]
mod bigtext;
#[path = "../../firmware/src/network_screen.rs"]
mod network_screen;
#[path = "../../firmware/src/wrapped_card.rs"]
mod wrapped_card;
// Shared verbatim so its tests pin both holds (5 s FULL ACCESS, 2 s else).
#[path = "../../firmware/src/card_hold.rs"]
#[allow(dead_code)]
mod card_hold;

use embedded_graphics::{
    mono_font::{MonoFont, MonoTextStyle, MonoTextStyleBuilder},
    pixelcolor::Rgb565,
    prelude::*,
    primitives::{Circle, PrimitiveStyle, PrimitiveStyleBuilder, Rectangle, StrokeAlignment},
    text::Text,
};
use embedded_graphics_simulator::{OutputSettingsBuilder, SimulatorDisplay};
use heartwood_common::phone_unlock;
use layout::{Layout, TagSide};
use palette::*;

/// A text style in `font` drawn in `colour`.
fn style(font: &'static MonoFont<'static>, colour: Rgb565) -> MonoTextStyle<'static, Rgb565> {
    MonoTextStyleBuilder::new()
        .font(font)
        .text_color(colour)
        .build()
}

fn layout_of<D: Dimensions>(d: &D) -> Layout {
    let s = d.bounding_box().size;
    Layout::new(s.width as i32, s.height as i32)
}

/// Header text (accent) + 1px accent rule beneath it — the brand scaffold most
/// screens share.
fn header<D: DrawTarget<Color = Rgb565>>(d: &mut D, l: &Layout, title: &str) {
    Text::new(title, Point::new(l.sx(2), l.sy(10)), style(l.font_header(), ACCENT))
        .draw(d)
        .ok();
    Rectangle::new(
        Point::new(l.sx(0), l.sy(14)),
        Size::new(l.w as u32, l.s(1) as u32),
    )
    .into_styled(PrimitiveStyle::with_fill(ACCENT))
    .draw(d)
    .ok();
}

fn display_app_label(label: &str) -> String {
    let label = label.trim();
    let label = if label.is_empty() { "app" } else { label };
    let mut chars = label.chars();
    let Some(first) = chars.next() else {
        return "App".to_string();
    };

    let mut out = String::new();
    out.extend(first.to_uppercase());
    out.extend(chars);
    out
}

fn kind_name(kind: u64) -> &'static str {
    match kind {
        0 => "Profile",
        1 => "Note",
        3 => "Contacts",
        4 => "DM (NIP-04)",
        30078 => "App Data",
        _ => "Unknown Kind",
    }
}

fn ellipsize_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    if max_chars <= 3 {
        return value.chars().take(max_chars).collect();
    }

    let mut out: String = value.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Normal ready screen shown while the signer is idle.
fn draw_ready<D: DrawTarget<Color = Rgb565>>(d: &mut D) {
    let l = layout_of(d);
    header(d, &l, "SIGNER READY");

    let large = style(l.font_large(), FG);
    let small = style(l.font_small(), FG);

    let title = "Sapwood";
    Text::new(title, Point::new(l.center_x(title.len() as i32 * Layout::glyph_w(l.font_large())), l.sy(34)), large)
        .draw(d)
        .ok();
    let manage = "USB/WiFi setup";
    Text::new(manage, Point::new(l.center_x(manage.len() as i32 * Layout::glyph_w(l.font_small())), l.sy(48)), small)
        .draw(d)
        .ok();
    let apps = "apps: bunker";
    Text::new(apps, Point::new(l.center_x(apps.len() as i32 * Layout::glyph_w(l.font_small())), l.sy(58)), small)
        .draw(d)
        .ok();
}

/// Idle identity screen: header, rule, npub wrapped across lines (mirrors
/// `oled::show_npub`).
fn draw_idle<D: DrawTarget<Color = Rgb565>>(d: &mut D, name: Option<&str>, npub: &str) {
    let l = layout_of(d);
    header(d, &l, "MASTER");
    let npub_font = if l.is_large() { l.font_body() } else { l.font_small() };
    let body = style(npub_font, FG);
    let gw = npub_font.character_size.width as i32;

    // Short, centred npub (head...tail). The full 63-char key in the big font
    // runs edge to edge (24 chars/line) and clips on any panel offset; the
    // shortened form is what clients show. The full key lives on the QR page.
    let short = if npub.len() > 24 {
        format!("{}...{}", &npub[..10], &npub[npub.len() - 6..])
    } else {
        npub.to_string()
    };

    if l.is_large() {
        match name {
            // Kind 0 known: a contact card — avatar disc on the left, name
            // right-aligned, no npub (it lives on the QR page).
            Some(n) => {
                let area_top = l.sy(14);
                let area_h = l.h - area_top;
                let r = area_h * 36 / 100;
                let cy = area_top + area_h / 2;
                let cx = l.sx(5) + r;
                // Placeholder avatar disc with the initial, until the device can
                // fetch + decode the real picture.
                Circle::new(Point::new(cx - r, cy - r), (r * 2) as u32)
                    .into_styled(PrimitiveStyle::with_fill(NOSTR))
                    .draw(d)
                    .ok();
                let init = n.chars().next().map(|c| c.to_ascii_uppercase()).unwrap_or('?').to_string();
                let lf = l.font_large();
                let iw = lf.character_size.width as i32;
                let ih = lf.character_size.height as i32;
                Text::new(&init, Point::new(cx - iw / 2, cy + ih / 3), style(lf, FG)).draw(d).ok();
                // Right block: name above the short npub, both right-aligned,
                // the pair vertically centred beside the avatar. Name shrinks if
                // it won't fit; generous right margin for this panel's short edge.
                let right = l.w - l.sx(14);
                let avail = right - (cx + r) - l.sx(4);
                let nf = if (n.len() as i32 * l.font_body().character_size.width as i32) <= avail {
                    l.font_body()
                } else {
                    l.font_small()
                };
                let sf = l.font_small();
                let nh = nf.character_size.height as i32;
                let sh = sf.character_size.height as i32;
                let gap = l.s(3);
                let block_top = cy - (nh + gap + sh) / 2;
                let nw = n.len() as i32 * nf.character_size.width as i32;
                Text::new(n, Point::new(right - nw, block_top + nh), style(nf, FG)).draw(d).ok();
                let sw = short.len() as i32 * sf.character_size.width as i32;
                Text::new(&short, Point::new(right - sw, block_top + nh + gap + sh), style(sf, MUTED))
                    .draw(d)
                    .ok();
            }
            // No profile yet: just the short npub, centred.
            None => {
                let x = l.center_x(short.len() as i32 * gw);
                Text::new(&short, Point::new(x, l.sy(40)), body).draw(d).ok();
            }
        }
        return;
    }

    // Mono OLED: the small font fits the full npub wrapped across lines. Reserve
    // the draw margin on both sides so the last glyph never clips.
    let margin = l.sx(2);
    let cpl = (((l.w - 2 * margin) / gw).max(1)) as usize;
    let glyph_h = npub_font.character_size.height as i32;
    let line_h = glyph_h + l.s(2);
    let n_lines = ((npub.len() + cpl - 1) / cpl) as i32;
    let top = l.sy(16);
    let block_h = n_lines * line_h;
    let mut y = top + ((l.h - top - block_h) / 2).max(0) + glyph_h;
    let mut pos = 0;
    while pos < npub.len() {
        let end = (pos + cpl).min(npub.len());
        Text::new(&npub[pos..end], Point::new(l.sx(2), y), body).draw(d).ok();
        y += line_h;
        pos = end;
    }
}

/// Idle locker summary, mirroring `oled::show_info_notes`. It deliberately
/// has counts only: no note value, mint, sender or secret belongs on an idle
/// panel.
fn draw_notes<D: DrawTarget<Color = Rgb565>>(d: &mut D, held: usize, received: usize, pending: usize) {
    let l = layout_of(d);
    header(d, &l, "NOTES");
    Text::new(&format!("{held} held"), Point::new(l.sx(4), l.sy(28)), style(l.font_body(), FG))
        .draw(d)
        .ok();
    Text::new(&format!("received: {received}"), Point::new(l.sx(4), l.sy(41)), style(l.font_small(), MUTED))
        .draw(d)
        .ok();
    Text::new(&format!("pending: {pending}"), Point::new(l.sx(4), l.sy(52)), style(l.font_small(), MUTED))
        .draw(d)
        .ok();
    Text::new("4/4", Point::new(l.w - l.sx(4) - 3 * Layout::glyph_w(l.font_small()), l.sy(62)), style(l.font_small(), MUTED))
        .draw(d)
        .ok();
}

/// Signing request: hold-to-sign header, app label, friendly kind label, kind
/// number, and countdown bar (mirrors `oled::show_sign_request_as`).
fn draw_sign<D: DrawTarget<Color = Rgb565>>(
    d: &mut D,
    label: &str,
    _method: &str,
    kind: u64,
    _content: &str,
    login_code: Option<&str>,
    heading: Option<&str>,
    secs: u32,
    total: u32,
) {
    let l = layout_of(d);
    let default_heading = if login_code.is_some() { "LOG IN" } else { "HOLD TO SIGN" };
    header(d, &l, heading.unwrap_or(default_heading));

    let body = style(l.font_body(), FG);
    let small = style(l.font_small(), FG);
    let app = ellipsize_chars(&display_app_label(label), l.chars_per_line(l.font_body()));
    Text::new(&app, Point::new(l.sx(2), l.sy(25)), body).draw(d).ok();

    if let Some(code) = login_code {
        // The login code replaces the kind lines (mirrors oled.rs).
        let scale = l.word_scale();
        let width = bigtext::scaled_text_width(code, l.font_large(), scale);
        bigtext::draw_text_scaled(d, code, Point::new(l.center_x(width), l.sy(46)), l.font_large(), scale, FG);
    } else {
        let kind_label = ellipsize_chars(kind_name(kind), l.chars_per_line(l.font_small()));
        Text::new(&kind_label, Point::new(l.sx(2), l.sy(39)), small).draw(d).ok();

        let kind_number = ellipsize_chars(&format!("kind {kind}"), l.chars_per_line(l.font_small()));
        Text::new(&kind_number, Point::new(l.sx(2), l.sy(48)), small).draw(d).ok();
    }

    draw_countdown(d, &l, secs, total);
}

/// A site link's LINK card (mirrors `oled::show_link_request`, which draws
/// on the extension card's rows, `FROM` where that card's hint goes). `part`
/// draws one piece alone for the geometry test (0 header, 1 AS, 2 scope,
/// 3 FROM, 4 countdown); `None` draws the card.
fn draw_link<D: DrawTarget<Color = Rgb565>>(
    d: &mut D,
    card: &heartwood_common::site_link::LinkCard,
    secs: u32,
    part: Option<usize>,
) {
    let l = layout_of(d);
    let [heading, as_line, scope, from] = link_lines(&l, card);
    let show = |n: usize| part.is_none_or(|p| p == n);
    if show(0) {
        header(d, &l, &heading);
    }
    if show(1) {
        Text::new(&as_line, Point::new(l.sx(2), l.sy(25)), style(l.font_body(), FG)).draw(d).ok();
    }
    if show(2) {
        Text::new(&scope, Point::new(l.sx(2), l.sy(35)), style(l.font_small(), FG)).draw(d).ok();
    }
    if show(3) {
        Text::new(&from, Point::new(l.sx(2), l.sy(45)), style(l.font_small(), ACCENT)).draw(d).ok();
    }
    if show(4) {
        draw_countdown(d, &l, secs, 30);
    }
}

/// The LINK card's lines as the firmware cuts them: to the span inside the
/// margins, per row font.
fn link_lines(l: &Layout, card: &heartwood_common::site_link::LinkCard) -> [String; 4] {
    card.lines(
        l.span_chars(None, l.font_header()),
        l.span_chars(None, l.font_body()),
        l.span_chars(None, l.font_small()),
    )
}

/// LINK cards for the preview and its tests: an everyday one, the longest
/// of everything, and one for an identity on another master.
fn sample_link_cards() -> [(&'static str, heartwood_common::site_link::LinkCard); 4] {
    use heartwood_common::policy::validate_exact_slot_policy;
    use heartwood_common::site_link::link_card;
    let sign = |kinds: Vec<u64>| {
        validate_exact_slot_policy(
            vec!["get_public_key".into(), "sign_event".into(), "nip44_encrypt".into(), "nip44_decrypt".into()],
            kinds,
            true,
        )
        .expect("a valid link policy")
    };
    let long = "W".repeat(64);
    [
        ("link", link_card("mysignet:kithmoot.com:1a2b3c4d", "master-1", 0, 0, &sign(vec![1, 7, 22242]), "My Signet phone")),
        (
            "link-longest",
            link_card(
                "mysignet:a-very-long-sign-in-host.example.co.uk:1a2b3c4d",
                &long,
                7,
                0,
                &sign(vec![]),
                &long,
            ),
        ),
        ("link-other-master", link_card("mysignet:kithmoot.com:1a2b3c4d", "persona", 3, 0, &sign(vec![1]), "phone")),
        // A link that only reads DMs, silently: the scope says so first.
        (
            "link-decrypt-only",
            link_card(
                "mysignet:kithmoot.com:1a2b3c4d",
                "persona",
                0,
                0,
                &validate_exact_slot_policy(vec!["get_public_key".into(), "nip44_decrypt".into()], vec![], true)
                    .expect("a valid link policy"),
                "phone",
            ),
        ),
    ]
}

/// Countdown bar: muted track + proportional fill coloured by urgency
/// (mirrors `oled::draw_countdown_bar`).
fn draw_countdown<D: DrawTarget<Color = Rgb565>>(d: &mut D, l: &Layout, secs: u32, total: u32) {
    let small = style(l.font_small(), FG);
    let bx = l.sx(2);
    let by = l.sy(52);
    let bw = l.s(100);
    let bh = l.s(8);
    Rectangle::new(Point::new(bx, by), Size::new(bw as u32, bh as u32))
        .into_styled(PrimitiveStyle::with_stroke(MUTED, l.s(1) as u32))
        .draw(d)
        .ok();
    let pct_left = if total > 0 { secs * 100 / total } else { 0 };
    let urgency = if pct_left > 50 {
        OK
    } else if pct_left > 20 {
        WARN
    } else {
        DANGER
    };
    let fill = if total > 0 {
        (secs * (bw as u32 - l.s(4) as u32)) / total
    } else {
        0
    };
    if fill > 0 {
        Rectangle::new(
            Point::new(bx + l.s(2), by + l.s(2)),
            Size::new(fill, (bh - l.s(4)).max(1) as u32),
        )
        .into_styled(PrimitiveStyle::with_fill(urgency))
        .draw(d)
        .ok();
    }
    Text::new(
        &format!("{}s", secs),
        Point::new(bx + bw + l.s(4), by + l.s(7)),
        small,
    )
    .draw(d)
    .ok();
}

/// A board's button tags (mirrors `oled::draw_button_tags`): which edge they
/// sit on, whether there is a cancel button ("NO"), and whether approve is the
/// upper of the two.
#[derive(Clone, Copy)]
struct Tags {
    side: TagSide,
    cancel: bool,
    approve_on_top: bool,
}

const HELTEC_TAGS: Tags = Tags { side: TagSide::Left, cancel: false, approve_on_top: true };
const TDISPLAY_TAGS: Tags = Tags { side: TagSide::Right, cancel: true, approve_on_top: false };
/// The Heltec with its screen turned through 180 degrees (display_flip.rs):
/// the PRG tag moves to the right-hand edge, level with the lower row.
const HELTEC_FLIPPED_TAGS: Tags = Tags { side: TagSide::Right, cancel: false, approve_on_top: false };

/// Each tag as (text, colour, position).
fn tag_items(l: &Layout, tags: Tags) -> Vec<(String, Rgb565, Point)> {
    let font = l.font_small();
    let approve = if tags.cancel { "YES" } else { "PRG" };
    let mut list = vec![(approve, OK, tags.approve_on_top)];
    if tags.cancel {
        list.push(("NO", DANGER, !tags.approve_on_top));
    }
    list.into_iter()
        .map(|(word, colour, top)| {
            let on_right = tags.side == TagSide::Right;
            let text = if on_right { format!("{word}>") } else { format!("<{word}") };
            let w = text.len() as i32 * Layout::glyph_w(font);
            let x = if on_right { l.w - w - l.s(1) } else { l.s(1) };
            let y = if top { l.sy(10) } else { l.sy(48) };
            (text, colour, Point::new(x, y))
        })
        .collect()
}

/// One piece of text on a card: (text, font, integer scale, colour, baseline).
type Item = (String, &'static MonoFont<'static>, i32, Rgb565, Point);

/// Draw one [`Item`] (scaled through bigtext, as the firmware does).
fn draw_item<D: DrawTarget<Color = Rgb565>>(d: &mut D, (text, font, scale, colour, p): &Item) {
    bigtext::draw_text_scaled(d, text, *p, font, *scale, *colour);
}

/// The enrol card's text `elapsed` whole seconds after it opened, one entry
/// per line. Mirrors `oled::show_enrol_approval`: the top line and hint in
/// the small font, centred clear of the tags; the page's words (two, two,
/// one) with their place numbers, at the size `Layout::enrol_geometry`
/// picks; and the countdown row's page marker and seconds. The hint offers
/// no hold until the gate has passed (`armed`). The countdown bar is a
/// rectangle, drawn separately.
fn enrol_items(
    l: &Layout,
    tags: Option<Tags>,
    words: &[&str; phone_unlock::REQUEST_CODE_WORDS],
    label: &str,
    elapsed: u32,
    armed: bool,
) -> Vec<Item> {
    let side = tags.map(|t| t.side);
    let g = l.enrol_geometry(side);
    let page = phone_unlock::enrol_page(elapsed);
    let secs = phone_unlock::ENROL_CARD_SECS.saturating_sub(elapsed);
    let card = phone_unlock::enrol_card(words, label, l.span_chars(side, l.font_small()), page);
    let small = l.font_small();
    let centred = |text: &str, y: i32| Point::new(l.center_in_span(side, text.len() as i32 * Layout::glyph_w(small)), y);

    let mut items: Vec<Item> = vec![(card.top.clone(), small, 1, ACCENT, centred(&card.top, g.top_y))];
    for ((place, word), y) in card.lines.iter().zip(g.word_y) {
        items.push((place.to_string(), small, 1, MUTED, Point::new(g.number_x, y)));
        items.push((word.clone(), g.word_font, g.word_scale, WARN, Point::new(g.word_x, y)));
    }
    // A tagged board's cancel button is its second one (T-Display); the
    // untagged C6 is drawn as a single-button board.
    let hint = phone_unlock::enrol_hint(tags.map(|t| t.cancel), tags.is_some_and(|t| t.cancel), armed).to_string();
    let p = centred(&hint, g.hint_y);
    items.push((hint, small, 1, MUTED, p));
    items.push((phone_unlock::enrol_page_marker(page).into(), small, 1, MUTED, Point::new(g.marker_x, g.secs_y)));
    items.push((format!("{secs}s"), small, 1, FG, Point::new(g.secs_x, g.secs_y)));
    items
}

/// The enrol card's countdown bar: outline (drawn inside the bar, so a thick
/// stroke on a large panel cannot poke out of the span) and fill (mirrors
/// `oled::draw_enrol_countdown`).
fn draw_enrol_bar<D: DrawTarget<Color = Rgb565>>(d: &mut D, l: &Layout, side: Option<TagSide>, secs: u32, total: u32) {
    let (x, y, w, h) = l.enrol_geometry(side).bar;
    Rectangle::new(Point::new(x, y), Size::new(w as u32, h as u32))
        .into_styled(
            PrimitiveStyleBuilder::new()
                .stroke_color(MUTED)
                .stroke_width(l.s(1) as u32)
                .stroke_alignment(StrokeAlignment::Inside)
                .build(),
        )
        .draw(d)
        .ok();
    let pct_left = if total > 0 { secs * 100 / total } else { 0 };
    let urgency = if pct_left > 50 { OK } else if pct_left > 20 { WARN } else { DANGER };
    let inner = w - 2 * l.s(2);
    let fill = if total > 0 { secs as i32 * inner / total as i32 } else { 0 };
    if fill > 0 {
        Rectangle::new(Point::new(x + l.s(2), y + l.s(2)), Size::new(fill as u32, (h - 2 * l.s(2)).max(1) as u32))
            .into_styled(PrimitiveStyle::with_fill(urgency))
            .draw(d)
            .ok();
    }
}

/// Add-an-unlock-phone card `elapsed` seconds after it opened (mirrors
/// `oled::show_enrol_approval`).
fn draw_enrol_card<D: DrawTarget<Color = Rgb565> + Dimensions>(
    d: &mut D,
    tags: Option<Tags>,
    words: &[&str; phone_unlock::REQUEST_CODE_WORDS],
    label: &str,
    elapsed: u32,
) {
    let l = layout_of(d);
    d.clear(BG).ok();
    let total = phone_unlock::ENROL_CARD_SECS;
    let armed = u64::from(elapsed) * 1000 >= phone_unlock::ENROL_GATE_MS;
    for item in enrol_items(&l, tags, words, label, elapsed, armed) {
        draw_item(d, &item);
    }
    if let Some(tags) = tags {
        for (text, colour, p) in tag_items(&l, tags) {
            Text::new(&text, p, style(l.font_small(), colour)).draw(d).ok();
        }
    }
    draw_enrol_bar(d, &l, tags.map(|t| t.side), total.saturating_sub(elapsed), total);
}

/// PHONE ADDED's text (mirrors `oled::show_phone_added`): the header and its
/// rule as every status card has them, then "check code" small, the code
/// itself at the card words' size, and "else revoke N" small.
fn phone_added_items(l: &Layout, check: &str, id: u32) -> Vec<Item> {
    let (font, scale) = l.card_word_font(None);
    let small = l.font_small();
    let header = l.font_header();
    let centred = |text: &str, font: &MonoFont<'_>, scale: i32, y: i32| {
        Point::new(l.center_x(bigtext::scaled_text_width(text, font, scale)), l.sy(y))
    };
    let hint = format!("else revoke {id}");
    vec![
        ("PHONE ADDED".into(), header, 1, ACCENT, centred("PHONE ADDED", header, 1, 10)),
        ("check code".into(), small, 1, MUTED, centred("check code", small, 1, 24)),
        (check.into(), font, scale, OK, centred(check, font, scale, 43)),
        (hint.clone(), small, 1, MUTED, centred(&hint, small, 1, 56)),
    ]
}

/// PHONE ADDED (mirrors `oled::show_phone_added`).
fn draw_phone_added<D: DrawTarget<Color = Rgb565> + Dimensions>(d: &mut D, check: &str, id: u32) {
    let l = layout_of(d);
    d.clear(BG).ok();
    for item in phone_added_items(&l, check, id) {
        draw_item(d, &item);
    }
    Rectangle::new(Point::new(l.sx(0), l.sy(14)), Size::new(l.w as u32, l.s(1) as u32))
        .into_styled(PrimitiveStyle::with_fill(ACCENT))
        .draw(d)
        .ok();
}

/// Hold-to-confirm screen: header, big percentage + progress bar in success
/// green (mirrors `oled::show_hold_progress`).
fn draw_confirm<D: DrawTarget<Color = Rgb565>>(d: &mut D, pct: u32) {
    let l = layout_of(d);
    header(d, &l, "CONFIRMING");
    let large = style(l.font_large(), OK);
    let txt = format!("{}%", pct.min(100));
    let tw = txt.len() as i32 * Layout::glyph_w(l.font_large());
    Text::new(&txt, Point::new(l.center_x(tw), l.sy(38)), large)
        .draw(d)
        .ok();
    let bx = l.sx(2);
    let by = l.sy(48);
    let bw = l.s(124);
    let bh = l.s(8);
    Rectangle::new(Point::new(bx, by), Size::new(bw as u32, bh as u32))
        .into_styled(PrimitiveStyle::with_stroke(MUTED, l.s(1) as u32))
        .draw(d)
        .ok();
    let fill = (pct.min(100) * (bw as u32 - l.s(2) as u32)) / 100;
    if fill > 0 {
        Rectangle::new(
            Point::new(bx + l.s(1), by + l.s(1)),
            Size::new(fill, (bh - l.s(2)).max(1) as u32),
        )
        .into_styled(PrimitiveStyle::with_fill(OK))
        .draw(d)
        .ok();
    }
}

/// A full-screen result banner: one big centred word in `colour` (mirrors
/// `oled::show_approved` / `show_denied` / `show_signed`).
fn draw_result<D: DrawTarget<Color = Rgb565>>(d: &mut D, word: &str, colour: Rgb565) {
    let l = layout_of(d);
    let large = style(l.font_large(), colour);
    let tw = word.len() as i32 * Layout::glyph_w(l.font_large());
    Text::new(word, Point::new(l.center_x(tw), l.sy(36)), large)
        .draw(d)
        .ok();
    // A colour rule under the word ties the banner to the semantic state.
    Rectangle::new(
        Point::new(l.sx(0), l.sy(44)),
        Size::new(l.w as u32, l.s(1) as u32),
    )
    .into_styled(PrimitiveStyle::with_fill(colour))
    .draw(d)
    .ok();
}

/// Network status card (mirrors `oled::show_status_card`). It deliberately
/// clears the whole frame first so a preceding legacy result screen cannot
/// leave either of its white rules behind.
fn draw_network_status<D>(d: &mut D, title: &str, hint: &str, colour: Rgb565)
where
    D: DrawTarget<Color = Rgb565> + Dimensions,
{
    draw_status_card(d, "NETWORK", title, hint, colour);
}

/// Any `oled::show_status_card` screen.
fn draw_status_card<D>(d: &mut D, header_text: &str, title: &str, hint: &str, colour: Rgb565)
where
    D: DrawTarget<Color = Rgb565> + Dimensions,
{
    let l = layout_of(d);
    d.clear(BG).ok();

    Text::new(
        header_text,
        Point::new(
            l.center_x(header_text.len() as i32 * Layout::glyph_w(l.font_header())),
            l.sy(10),
        ),
        style(l.font_header(), ACCENT),
    )
    .draw(d)
    .ok();
    Rectangle::new(
        Point::new(l.sx(0), l.sy(14)),
        Size::new(l.w as u32, l.s(1) as u32),
    )
    .into_styled(PrimitiveStyle::with_fill(ACCENT))
    .draw(d)
    .ok();

    let available = l.w - l.sx(4);
    let title_font = if title.len() as i32 * Layout::glyph_w(l.font_large()) <= available {
        l.font_large()
    } else if title.len() as i32 * Layout::glyph_w(l.font_body()) <= available {
        l.font_body()
    } else {
        l.font_small()
    };
    Text::new(
        title,
        Point::new(
            l.center_x(title.len() as i32 * Layout::glyph_w(title_font)),
            l.sy(38),
        ),
        style(title_font, colour),
    )
    .draw(d)
    .ok();
    Text::new(
        hint,
        Point::new(
            l.center_x(hint.len() as i32 * Layout::glyph_w(l.font_small())),
            l.sy(53),
        ),
        style(l.font_small(), MUTED),
    )
    .draw(d)
    .ok();
}

fn draw_change_approval<D>(d: &mut D, remaining: u32)
where
    D: DrawTarget<Color = Rgb565> + Dimensions,
{
    let l = layout_of(d);
    d.clear(BG).ok();
    let header_text = "CONFIRM CHANGE";
    Text::new(
        header_text,
        Point::new(
            l.center_x(header_text.len() as i32 * Layout::glyph_w(l.font_header())),
            l.sy(10),
        ),
        style(l.font_header(), ACCENT),
    )
    .draw(d)
    .ok();
    Rectangle::new(
        Point::new(l.sx(0), l.sy(14)),
        Size::new(l.w as u32, l.s(1) as u32),
    )
    .into_styled(PrimitiveStyle::with_fill(ACCENT))
    .draw(d)
    .ok();
    let title = "Set network config?";
    let title_font = if title.len() as i32 * Layout::glyph_w(l.font_body()) <= l.w - l.sx(4) {
        l.font_body()
    } else {
        l.font_small()
    };
    Text::new(
        title,
        Point::new(
            l.center_x(title.len() as i32 * Layout::glyph_w(title_font)),
            l.sy(36),
        ),
        style(title_font, WARN),
    )
    .draw(d)
    .ok();
    let hint = format!("Hold button - {remaining}s");
    Text::new(
        &hint,
        Point::new(
            l.center_x(hint.len() as i32 * Layout::glyph_w(l.font_small())),
            l.sy(57),
        ),
        style(l.font_small(), MUTED),
    )
    .draw(d)
    .ok();
}

fn draw_legacy_result_rules<D>(d: &mut D)
where
    D: DrawTarget<Color = Rgb565> + Dimensions,
{
    let l = layout_of(d);
    for y in [18, 44] {
        Rectangle::new(
            Point::new(l.sx(0), l.sy(y)),
            Size::new(l.w as u32, l.s(1) as u32),
        )
        .into_styled(PrimitiveStyle::with_fill(FG))
        .draw(d)
        .ok();
    }
}

fn assert_no_legacy_white_rules(d: &SimulatorDisplay<Rgb565>) {
    let l = layout_of(d);
    for y in [l.sy(18), l.sy(44)] {
        let white = (0..l.w)
            .filter(|x| d.get_pixel(Point::new(*x, y)) == FG)
            .count();
        assert!(
            white < l.w as usize / 2,
            "stale full-width white rule remained at y={y}"
        );
    }
}

/// Recovery-word walkthrough, mirroring `oled::show_recovery_word`. The caption
/// between the rule and the word is the whole point of previewing this screen:
/// it must not collide with the FONT_10X20 word on any panel.
fn draw_recovery_word<D: DrawTarget<Color = Rgb565>>(
    d: &mut D,
    index: usize,
    total: usize,
    word: &str,
    role: &str,
) {
    let l = layout_of(d);
    header(d, &l, &format!("WORD {index} OF {total}"));

    if !role.is_empty() {
        Text::new(role, Point::new(l.sx(2), l.sy(26)), style(l.font_small(), ACCENT))
            .draw(d)
            .ok();
    }

    let scale = l.word_scale();
    let width = bigtext::scaled_text_width(word, l.font_large(), scale);
    let x = l.center_x(width);
    bigtext::draw_text_scaled(d, word, Point::new(x, l.sy(44)), l.font_large(), scale, FG);

    let footer = if index >= total { "tap PRG to finish" } else { "tap PRG for next" };
    Text::new(footer, Point::new(l.sx(2), l.sy(62)), style(l.font_small(), FG))
        .draw(d)
        .ok();
}

/// The one-off explainer shown before the walkthrough, mirroring
/// `oled::show_recovery_prefix_notice`.
fn draw_recovery_prefix_notice<D: DrawTarget<Color = Rgb565>>(d: &mut D) {
    let l = layout_of(d);
    header(d, &l, "BEFORE YOU WRITE");
    let body = style(l.font_body(), FG);
    Text::new("Words 1-7 are", Point::new(l.sx(4), l.sy(32)), body).draw(d).ok();
    Text::new("format, not key.", Point::new(l.sx(4), l.sy(46)), body).draw(d).ok();
    Text::new(
        "Same start every time",
        Point::new(l.sx(2), l.sy(60)),
        style(l.font_small(), FG),
    )
    .draw(d)
    .ok();
}

/// Restore word picker, mirroring `oled::show_word_entry`. Rendered here to
/// judge how the big word, the subtitle and the legend actually sit on each
/// panel — the legend is the widest fixed string on any Heartwood screen.
fn draw_word_entry<D: DrawTarget<Color = Rgb565>>(
    d: &mut D,
    word_index: usize,
    total: usize,
    big_text: &str,
    underline: bool,
    subtitle: &str,
    legend: &str,
) {
    let l = layout_of(d);
    header(d, &l, &format!("WORD {word_index}/{total}"));

    let scale = l.word_scale();
    let width = bigtext::scaled_text_width(big_text, l.font_large(), scale);
    let x = l.center_x(width);
    bigtext::draw_text_scaled(d, big_text, Point::new(x, l.sy(40)), l.font_large(), scale, FG);
    if underline {
        Rectangle::new(Point::new(x, l.sy(43)), Size::new(width as u32, l.s(1) as u32))
            .into_styled(PrimitiveStyle::with_fill(FG))
            .draw(d)
            .ok();
    }

    Text::new(subtitle, Point::new(l.sx(2), l.sy(54)), style(l.font_small(), FG)).draw(d).ok();
    Text::new(legend, Point::new(l.sx(2), l.sy(62)), style(l.font_small(), FG)).draw(d).ok();
}

/// Error card, mirroring `oled::show_error` — including its newline handling,
/// which is embedded-graphics' own. Rendered here because the RNG refusal
/// messages are the only two-line error strings on the device and nothing
/// checked they fit the narrowest panel.
fn draw_error<D: DrawTarget<Color = Rgb565>>(d: &mut D, msg: &str) {
    let l = layout_of(d);
    Text::new(msg, Point::new(l.sx(0), l.sy(30)), style(l.font_body(), DANGER))
        .draw(d)
        .ok();
}

/// The inverted FULL ACCESS bar (mirrors `oled::draw_full_access_header`):
/// a filled bar with the header cut out of it in the background colour. No
/// other screen here or in oled.rs may draw inverted text.
fn draw_full_access_header<D: DrawTarget<Color = Rgb565>>(d: &mut D, l: &Layout) {
    let g = l.full_access_geometry();
    let (x, y, w, h) = g.bar;
    Rectangle::new(Point::new(x, y), Size::new(w as u32, h as u32))
        .into_styled(PrimitiveStyle::with_fill(ACCENT))
        .draw(d)
        .ok();
    let header = heartwood_common::owner_pairing::FULL_ACCESS_HEADER;
    let hx = l.center_x(header.len() as i32 * Layout::glyph_w(l.font_header()));
    Text::new(header, Point::new(hx, g.header_y), style(l.font_header(), BG)).draw(d).ok();
}

/// The FULL ACCESS card's resting text (mirrors `oled::show_full_access`):
/// words page `page` in the geometry's word font, then the scope, the
/// style's lines and the hint (`COMPARE ALL 5 WORDS` until `armed`, then the
/// hold line), centred, small font, and the page marker and seconds left on
/// the countdown row. The header bar and the countdown bar are drawn
/// separately.
fn full_access_items(
    l: &Layout,
    words: &[&str; heartwood_common::owner_pairing::PAIR_WORDS],
    act_as: &[String],
    style_kind: heartwood_common::owner_pairing::Style,
    secs: u32,
    page: usize,
    armed: bool,
) -> Vec<Item> {
    use heartwood_common::owner_pairing as op;
    let g = l.full_access_geometry();
    let small = l.font_small();
    let card = op::full_access_card("", 3, &[0x42; 32], act_as, style_kind);
    let line = op::pair_word_line(words, page);
    let wx = l.center_in_span(None, line.len() as i32 * Layout::glyph_w(g.word_font));
    let mut items: Vec<Item> = vec![(line, g.word_font, 1, WARN, Point::new(wx, g.word_y))];
    let mut lines: Vec<(String, Rgb565)> = vec![(card.scope.to_string(), WARN)];
    lines.extend(card.style_lines.iter().map(|line| (line.to_string(), FG)));
    lines.push((op::full_access_hint(armed).to_string(), if armed { ACCENT } else { MUTED }));
    items.extend(lines.into_iter().enumerate().map(|(i, (text, colour))| {
        let x = l.center_in_span(None, text.len() as i32 * Layout::glyph_w(small));
        (text, small, 1, colour, Point::new(x, g.first_y + i as i32 * g.pitch))
    }));
    items.push((phone_unlock::enrol_page_marker(page).to_string(), small, 1, MUTED, Point::new(g.marker_x, g.secs_y)));
    items.push((format!("{secs}s"), small, 1, FG, Point::new(g.secs_x, g.secs_y)));
    items
}

/// The FULL ACCESS card's countdown bar (mirrors
/// `oled::draw_full_access_countdown`).
fn draw_full_access_bar<D: DrawTarget<Color = Rgb565>>(d: &mut D, l: &Layout, secs: u32, total: u32) {
    let (x, y, w, h) = l.full_access_geometry().countdown;
    Rectangle::new(Point::new(x, y), Size::new(w as u32, h as u32))
        .into_styled(
            PrimitiveStyleBuilder::new()
                .stroke_color(MUTED)
                .stroke_width(l.s(1) as u32)
                .stroke_alignment(StrokeAlignment::Inside)
                .build(),
        )
        .draw(d)
        .ok();
    let pct_left = if total > 0 { secs * 100 / total } else { 0 };
    let urgency = if pct_left > 50 { OK } else if pct_left > 20 { WARN } else { DANGER };
    let inner = w - 2 * l.s(2);
    let fill = if total > 0 { (secs.min(total) as i32 * inner) / total as i32 } else { 0 };
    if fill > 0 {
        Rectangle::new(Point::new(x + l.s(2), y + l.s(2)), Size::new(fill as u32, (h - 2 * l.s(2)).max(1) as u32))
            .into_styled(PrimitiveStyle::with_fill(urgency))
            .draw(d)
            .ok();
    }
}

/// The FULL ACCESS card at rest, `secs` seconds left, on words page `page`.
#[allow(clippy::too_many_arguments)]
fn draw_full_access<D: DrawTarget<Color = Rgb565> + Dimensions>(
    d: &mut D,
    words: &[&str; heartwood_common::owner_pairing::PAIR_WORDS],
    act_as: &[String],
    style_kind: heartwood_common::owner_pairing::Style,
    secs: u32,
    page: usize,
    armed: bool,
) {
    let l = layout_of(d);
    d.clear(BG).ok();
    draw_full_access_header(d, &l);
    for item in full_access_items(&l, words, act_as, style_kind, secs, page, armed) {
        draw_item(d, &item);
    }
    draw_full_access_bar(d, &l, secs, heartwood_common::owner_pairing::FULL_ACCESS_CARD_SECS as u32);
}

/// The hold screen's text (mirrors `oled::show_full_access_hold`): the label
/// (small font, shortened past the span), then all five words on three lines
/// (`w1 w2`, `w3 w4`, `w5`) at the largest font that fits.
fn full_access_hold_items(l: &Layout, label: &str, words: &[&str; heartwood_common::owner_pairing::PAIR_WORDS]) -> Vec<Item> {
    use heartwood_common::owner_pairing as op;
    let h = l.full_access_hold_geometry();
    let small = l.font_small();
    let centred = |text: &str, font: &MonoFont, y: i32| Point::new(l.center_in_span(None, text.len() as i32 * Layout::glyph_w(font)), y);
    let label = op::full_access_card(label, l.span_chars(None, small), &[0x42; 32], &[], op::Style::Everyday).label;
    let mut items: Vec<Item> = vec![(label.clone(), small, 1, FG, centred(&label, small, h.label_y))];
    for (page, y) in h.word_y.into_iter().enumerate() {
        let line = op::pair_word_line(words, page);
        items.push((line.clone(), h.word_font, 1, WARN, centred(&line, h.word_font, y)));
    }
    items
}

/// The hold screen's progress bar at `pct`.
fn draw_full_access_hold_bar<D: DrawTarget<Color = Rgb565>>(d: &mut D, l: &Layout, pct: u32) {
    let (x, y, w, bh) = l.full_access_hold_geometry().bar;
    Rectangle::new(Point::new(x, y), Size::new(w as u32, bh as u32))
        .into_styled(
            PrimitiveStyleBuilder::new()
                .stroke_color(MUTED)
                .stroke_width(l.s(1) as u32)
                .stroke_alignment(StrokeAlignment::Inside)
                .build(),
        )
        .draw(d)
        .ok();
    let fill = pct.min(100) as i32 * (w - 2 * l.s(1)) / 100;
    if fill > 0 {
        Rectangle::new(Point::new(x + l.s(1), y + l.s(1)), Size::new(fill as u32, (bh - 2 * l.s(1)).max(1) as u32))
            .into_styled(PrimitiveStyle::with_fill(OK))
            .draw(d)
            .ok();
    }
}

/// The FULL ACCESS card's hold screen, `pct` of the 5 s hold done.
fn draw_full_access_hold<D: DrawTarget<Color = Rgb565> + Dimensions>(
    d: &mut D,
    label: &str,
    words: &[&str; heartwood_common::owner_pairing::PAIR_WORDS],
    pct: u32,
) {
    let l = layout_of(d);
    d.clear(BG).ok();
    draw_full_access_header(d, &l);
    for item in full_access_hold_items(&l, label, words) {
        draw_item(d, &item);
    }
    draw_full_access_hold_bar(d, &l, pct);
}

/// Five of the longest words the pairing words can be (eight letters).
fn longest_pair_words() -> [&'static str; heartwood_common::owner_pairing::PAIR_WORDS] {
    let long: Vec<&'static str> = (0..heartwood_common::spoken_words::WORDLIST_LEN)
        .map(heartwood_common::spoken_words::word)
        .filter(|w| w.len() == heartwood_common::spoken_words::WORDLIST_MAX_LEN)
        .take(heartwood_common::owner_pairing::PAIR_WORDS)
        .collect();
    core::array::from_fn(|i| long[i])
}

/// The refusal a FULL ACCESS card closed by the one-card rule draws, opened
/// or still queued (`show_full_access_blocked` in relay.rs, review round 3,
/// S1): title and hint under "NOT DONE". `error_card_tests` checks these are
/// the firmware's own words.
const FULL_ACCESS_BLOCKED: (&str, &str) = ("Pairing blocked", "2nd request");

/// A LINK card a second link ask closed, and one the slot tables overtook
/// (`show_card_blocked` in relay.rs, site links design 4.4): the same
/// refusal in its own words, `common::site_link::LinkClose::blocked`'s.
fn link_blocked() -> [(&'static str, (&'static str, &'static str)); 2] {
    use heartwood_common::site_link::{LinkClose, LinkRefusal};
    let words = |why| LinkClose::Refused(why).blocked().expect("a refused LINK card draws a refusal");
    [("link-blocked", words(LinkRefusal::AnotherLink)), ("link-stale", words(LinkRefusal::SlotsChanged))]
}

fn render(name: &str, w: u32, h: u32, draw: impl Fn(&mut SimulatorDisplay<Rgb565>)) {
    let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(w, h));
    d.clear(BG).ok();
    draw(&mut d);
    let out = d.to_rgb_output_image(&OutputSettingsBuilder::new().scale(3).build());
    let path = format!("out/{name}.png");
    out.save_png(&path).unwrap();
    println!("wrote {path} ({w}x{h})");
}

fn main() {
    std::fs::create_dir_all("out").unwrap();
    let wrapped_only = std::env::args().any(|arg| arg == "--wrapped-only");
    let network_only = std::env::args().any(|arg| arg == "--network-only");
    let npub = "npub1sg6plzptd64u62a878hep2kev88swjh3tw00gjsfl8f237lmu63q0uf63m";
    let wrapped_target = "npub1gekhljh9v0jukzdq6xrshdvqx3yqgctc0xs5jjw0yg597xaw8uns47vduw";
    let boards = [("heltec", 128u32, 64u32), ("tdisplay", 240, 135), ("c6", 172, 320), ("c6-landscape", 320, 172)];

    for (b, w, h) in boards {
        if wrapped_only {
            for page in 0..3 {
                render(&format!("wrapped-restore-p{}-{b}", page + 1), w, h, |d| {
                    wrapped_card::draw(d, "RESTORE RAW SLOT 7", "ROOT 0 MODE 1", npub, wrapped_target, 45, page, true)
                });
            }
            continue;
        }

        for (name, ssid, status, rssi) in [
            ("online", "BOTEL-MARINA", "online", Some(-58)),
            ("weak", "Pixel_4748", "online", Some(-83)),
            ("joining", "A very long saved network name!!", "joining wifi", None),
        ] {
            render(&format!("wifi-{name}-{b}"), w, h, |d| {
                network_screen::draw(d, "WiFi standalone", Some(ssid), status, rssi);
            });
        }
        render(&format!("wifi-usb-{b}"), w, h, |d| {
            network_screen::draw(d, "USB bridge", None, "radio off", None);
        });
        if network_only {
            continue;
        }
        render(&format!("ready-{b}"), w, h, |d| draw_ready(d));
        for page in 0..3 {
            render(&format!("wrapped-restore-p{}-{b}", page + 1), w, h, |d| {
                wrapped_card::draw(d, "RESTORE RAW SLOT 7", "ROOT 0 MODE 1", npub, wrapped_target, 45, page, true)
            });
        }

        // The FULL ACCESS card (one-hold pairing spec 4.2): every words page
        // at rest with the longest words, Extra careful once armed, then the
        // hold screen with a label past the panel's width.
        {
            use heartwood_common::owner_pairing::Style;
            let persona = vec!["persona".to_string()];
            let both = vec!["natural-person".to_string(), "persona".to_string()];
            let long = longest_pair_words();
            let vector = heartwood_common::owner_pairing::pair_words(&[0x42; 32]);
            for page in 0..heartwood_common::owner_pairing::PAIR_WORD_PAGES {
                render(&format!("full-access-everyday-p{}-{b}", page + 1), w, h, |d| {
                    draw_full_access(d, &long, &persona, Style::Everyday, 45 - 4 * page as u32, page, false)
                });
            }
            render(&format!("full-access-careful-armed-{b}"), w, h, |d| {
                draw_full_access(d, &vector, &both, Style::Careful, 20, 0, true)
            });
            render(&format!("full-access-hold-{b}"), w, h, |d| {
                draw_full_access_hold(d, "My Signet on the kitchen tablet, spare", &long, 60)
            });
        }
        let tags = match b {
            "heltec" => Some(HELTEC_TAGS),
            "tdisplay" => Some(TDISPLAY_TAGS),
            _ => None,
        };
        let words = phone_unlock::request_words(&[0xAB; 32]);
        // One render per page, before the gate (0, 4 and 8 s), and page 1
        // again once it has passed (12 s), when the hint offers the hold.
        for (name, elapsed) in [("page1", 0), ("page2", 4), ("page3", 8), ("armed", 12)] {
            render(&format!("enrol-{b}-{name}"), w, h, |d| draw_enrol_card(d, tags, &words, "Pixel 8", elapsed));
            render(&format!("enrol-longest-{b}-{name}"), w, h, |d| {
                draw_enrol_card(d, tags, &["abstract", "accident", "acoustic", "absolute", "activity"], "WWWWWWWWWWWWWWWW", elapsed)
            });
        }
        if b == "heltec" {
            // The screen turned through 180 degrees: "PRG>" bottom right.
            render("enrol-heltec-flipped-armed", w, h, |d| draw_enrol_card(d, Some(HELTEC_FLIPPED_TAGS), &words, "Pixel 8", 12));
        }
        render(&format!("phone-added-{b}"), w, h, |d| draw_phone_added(d, "9B6 164", u32::MAX));
        render(&format!("idle-{b}"), w, h, |d| draw_idle(d, None, npub));
        render(&format!("idle-named-{b}"), w, h, |d| draw_idle(d, Some("TheCryptoDonkey"), npub));
        render(&format!("notes-{b}"), w, h, |d| draw_notes(d, 6, 2, 1));
        render(&format!("sign-{b}"), w, h, |d| {
            draw_sign(d, "primal", "sign_event", 30078, "Sync app settings", None, None, 18, 30)
        });
        render(&format!("login-{b}"), w, h, |d| {
            draw_sign(d, "default", "sign_event", 22242, "Log in to my-node", Some("4821"), None, 18, 30)
        });
        render(&format!("login-allow-as-{b}"), w, h, |d| {
            let heading = heartwood_common::encoding::card_heading("LOG IN AS", "natural-person");
            draw_sign(d, "default", "sign_event", 22242, "Log in to my-node", Some("4821"), Some(&heading), 18, 30)
        });
        render(&format!("login-longest-{b}"), w, h, |d| {
            draw_sign(d, "WWWWWWWWWWWWWWWWWWWW", "sign_event", 22242, "Log in to my-node", Some("88888888"), None, 18, 30)
        });
        for (name, card) in sample_link_cards() {
            render(&format!("{name}-{b}"), w, h, |d| draw_link(d, &card, 18, None));
        }
        render(&format!("sign-urgent-{b}"), w, h, |d| {
            draw_sign(d, "primal", "sign_event", 30078, "Sync app settings", None, None, 4, 30)
        });
        render(&format!("confirm-{b}"), w, h, |d| draw_confirm(d, 60));
        render(&format!("approved-{b}"), w, h, |d| draw_result(d, "APPROVED", OK));
        render(&format!("denied-{b}"), w, h, |d| draw_result(d, "DENIED", DANGER));
        render(&format!("full-access-blocked-{b}"), w, h, |d| {
            draw_status_card(d, "NOT DONE", FULL_ACCESS_BLOCKED.0, FULL_ACCESS_BLOCKED.1, DANGER)
        });
        for (name, (title, why)) in link_blocked() {
            render(&format!("{name}-{b}"), w, h, |d| draw_status_card(d, "NOT DONE", title, why, DANGER));
        }
        // The recovery walkthrough at its three captions, on every panel: the
        // caption sits between the rule and the word and must clear both.
        render(&format!("recovery-notice-{b}"), w, h, |d| {
            draw_recovery_prefix_notice(d)
        });
        render(&format!("recovery-format-{b}"), w, h, |d| {
            draw_recovery_word(d, 1, 19, "edge", "SAME ON EVERY KEY")
        });
        render(&format!("recovery-header-{b}"), w, h, |d| {
            draw_recovery_word(d, 3, 19, "dolphin", "HEADER, NOT SECRET")
        });
        render(&format!("recovery-secret-{b}"), w, h, |d| {
            draw_recovery_word(d, 19, 19, "tomorrow", "SECRET")
        });
        render(&format!("entry-letter-{b}"), w, h, |d| {
            draw_word_entry(d, 3, 19, "dol", false, "14 words match", "tap=next   hold=back")
        });
        render(&format!("entry-word-{b}"), w, h, |d| {
            draw_word_entry(d, 3, 19, "dolphin", true, "use this word", "tap=pick   hold=back")
        });
        render(&format!("entry-twobutton-{b}"), w, h, |d| {
            let l = Layout::new(w as i32, h as i32);
            let legend = if l.chars_per_line(l.font_small()) >= 34 {
                "A/B move  holdB pick  holdA back"
            } else {
                "A/B move  holdA back"
            };
            draw_word_entry(d, 3, 19, "dolphin", true, "use this word", legend)
        });
        render(&format!("entry-longest-{b}"), w, h, |d| {
            draw_word_entry(d, 3, 19, "announce", true, "use this word", "tap=pick   hold=back")
        });
        render(&format!("error-rng-wipe-{b}"), w, h, |d| {
            draw_error(d, "Power-cycle once\nthen generate")
        });
        render(&format!("error-storage-hold-{b}"), w, h, |d| {
            draw_error(d, "STORAGE HOLD\nPreserve device\nRecovery needed")
        });
        render(&format!("error-crypto-hold-{b}"), w, h, |d| {
            draw_error(d, "CRYPTO HOLD\nPreserve device\nRecovery needed")
        });
        render(&format!("error-rng-failed-{b}"), w, h, |d| {
            draw_error(d, "RNG self-test failed\nrefusing to generate")
        });
    }

    if network_only || wrapped_only {
        return;
    }

    // Focused T-Display network-operation gallery. The transition case first
    // draws the old two-white-rule result frame, then the new status card; the
    // pixel assertion proves the full-frame clear removed both stale rules.
    render("network-approval-tdisplay", 240, 135, |d| {
        draw_change_approval(d, 24)
    });
    render("network-saving-tdisplay", 240, 135, |d| {
        draw_network_status(d, "Saving", "Storing network settings", WARN)
    });
    render("network-joining-tdisplay", 240, 135, |d| {
        draw_network_status(d, "Joining WiFi", "Please wait", WARN)
    });
    render("network-opening-relay-tdisplay", 240, 135, |d| {
        draw_network_status(d, "Opening relay", "Connecting securely", WARN)
    });
    render("network-online-tdisplay", 240, 135, |d| {
        draw_network_status(d, "Online", "Remote signing ready", OK)
    });
    render("network-radio-off-tdisplay", 240, 135, |d| {
        draw_network_status(d, "Saved", "Rebooting - radio off", OK)
    });
    render("network-update-failed-tdisplay", 240, 135, |d| {
        draw_network_status(d, "Update not confirmed", "Safety timeout reached", DANGER)
    });
    render("network-rollback-tdisplay", 240, 135, |d| {
        draw_legacy_result_rules(d);
        draw_network_status(d, "Rolling back", "Restoring last network", WARN);
        assert_no_legacy_white_rules(d);
    });
}

#[cfg(test)]
mod error_card_tests {
    use super::layout::Layout;

    /// `oled::show_error` draws its message in `font_body` from `sx(0)` and does
    /// NOT wrap: embedded-graphics honours the `\n` and silently clips anything
    /// wider than the panel. On the 128x64 mono OLED that is 18 glyphs, and five
    /// cards were over it — including the two that tell an owner whether their
    /// signer's RNG is trustworthy, which read "RNG self-test faile / refusing
    /// to generat" on real hardware (2026-09-12).
    ///
    /// This scans the firmware sources rather than a list of constants kept in
    /// step by hand, so a card added in any module is covered the day it lands.
    /// Keep lines inside the budget or give the card its own screen; do not
    /// widen this test.
    #[test]
    fn no_show_error_card_is_clipped_on_the_narrowest_panel() {
        let l = Layout::new(Layout::BASE_W, Layout::BASE_H);
        let budget = l.chars_per_line(l.font_body());
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src");

        let mut checked = 0usize;
        let mut offenders: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(dir).expect("firmware/src is readable") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            let source = std::fs::read_to_string(&path).expect("source is readable");
            for call in source.match_indices("show_error(") {
                let rest = &source[call.0 + "show_error(".len()..];
                let region = &rest[..rest.find(");").map(|i| i.min(400)).unwrap_or(400.min(rest.len()))];
                for literal in string_literals(region) {
                    for line in literal.split("\\n") {
                        checked += 1;
                        if line.chars().count() > budget {
                            offenders.push(format!(
                                "{name}: {} chars (budget {budget}): {line:?}",
                                line.chars().count()
                            ));
                        }
                    }
                }
            }
        }

        assert!(checked > 0, "scan found no show_error literals — the parser has drifted");
        assert!(offenders.is_empty(), "clipped error cards:\n  {}", offenders.join("\n  "));
    }

    #[test]
    fn storage_and_crypto_boot_hold_cards_fit_every_panel_in_both_dimensions() {
        use super::{style, DANGER};
        use embedded_graphics::{prelude::*, text::Text};
        let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/main.rs")).unwrap();
        for (function, heading) in [("storage_boot_hold", "STORAGE HOLD"), ("crypto_boot_hold", "CRYPTO HOLD")] {
          let start = source.find(&format!("fn {function}(")).unwrap();
          let body = &source[start..source[start..].find("fn main()").unwrap() + start];
          let literal = string_literals(body).into_iter().find(|s| s.starts_with(heading)).unwrap();
          let message = literal.replace("\\n", "\n");
          for (w, h) in [(128, 64), (240, 135), (172, 320), (320, 172)] {
            let l = Layout::new(w, h);
            let text = Text::new(&message, Point::new(l.sx(0), l.sy(30)), style(l.font_body(), DANGER));
            let bounds = text.bounding_box();
            assert!(bounds.top_left.x >= 0 && bounds.top_left.y >= 0);
            assert!(bounds.bottom_right().unwrap().x < w && bounds.bottom_right().unwrap().y < h, "{heading} clips on {w}x{h}: {bounds:?}");
          }
        }
    }

    /// `oled::show_unseal_progress` swaps its header for a warning on the last
    /// PIN guess the wipe counter allows. That screen is not mirrored here, so
    /// this reads its words from oled.rs and checks the swapped header and the
    /// unchanged "Keep power on" line sit inside the margins of every panel,
    /// drawn where the firmware draws them.
    #[test]
    fn the_last_pin_attempt_warning_fits_every_panel() {
        use super::{style, OK, WARN};
        use embedded_graphics::{prelude::*, text::Text};
        let oled = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/oled.rs")).unwrap();
        let start = oled.find("pub fn show_unseal_progress(").expect("show_unseal_progress");
        let body = &oled[start..start + oled[start..].find("\n}\n").unwrap()];
        let literals = string_literals(body);
        for expected in ["LAST ATTEMPT", "UNSEALING", "Keep power on"] {
            assert!(literals.iter().any(|s| s == expected), "show_unseal_progress no longer draws {expected:?}");
        }
        for (w, h) in [(128, 64), (240, 135), (172, 320), (320, 172)] {
            let l = Layout::new(w, h);
            let (left, right) = l.text_span(None);
            for (text, font, colour) in [("LAST ATTEMPT", l.font_header(), WARN), ("Keep power on", l.font_body(), OK)] {
                let x = l.center_in_span(None, text.len() as i32 * Layout::glyph_w(font));
                let bounds = Text::new(text, Point::new(x, l.sy(10)), style(font, colour)).bounding_box();
                let end = bounds.bottom_right().unwrap().x;
                assert!(bounds.top_left.x >= left && end < right, "{text:?} leaves the span on {w}x{h}: {bounds:?}");
            }
        }
    }

    /// In the WiFi loop a streamed import's COMMIT is a card frame, so the
    /// generic card gate in `poll_usb_frame` refuses it under a relay card
    /// before its arm runs. The deferral that keeps the staging for the
    /// host's next COMMIT must therefore sit in that gate, ahead of the
    /// refusal and its `return`, and only for an authenticated bridge
    /// session (the gate runs before the arm's own auth check). Re-review,
    /// 2026-12-04: it had been in the arm, where it was never reached.
    #[test]
    fn a_commit_refused_under_a_relay_card_keeps_its_staging() {
        use heartwood_common::phone_unlock::{cable_frame_claim, CableClaim};
        use heartwood_common::types::FRAME_TYPE_BACKUP_IMPORT_COMMIT;
        assert_eq!(cable_frame_claim(FRAME_TYPE_BACKUP_IMPORT_COMMIT, &[0; 8], None), CableClaim::Card);
        let relay = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/relay.rs")).unwrap();
        let start = relay.find("fn poll_usb_frame(").expect("poll_usb_frame is in relay.rs");
        let body = &relay[start..start + relay[start..].find("\n}\n").unwrap()];
        let gate_at = body
            .find("if claim == heartwood_common::phone_unlock::CableClaim::Card && cable_card_refused(ctx)")
            .expect("the card gate");
        let dispatch_at = body.find("    match frame.frame_type {").expect("the dispatch match");
        assert!(gate_at < dispatch_at, "the card gate runs before the dispatch");
        let gate = &body[gate_at..gate_at + body[gate_at..].find("\n    }\n").expect("the gate's end")];
        let guard = gate
            .find("frame.frame_type == FRAME_TYPE_BACKUP_IMPORT_COMMIT && ctx.policy_engine.bridge_authenticated")
            .expect("the gate defers an authenticated COMMIT");
        let deferred = gate.find("ctx.backup_sessions.commit_deferred(").expect("the gate keeps the staging");
        let refused = gate.find("b\"approval on screen\"").expect("the gate refuses");
        let returned = gate.find("return true;").expect("the gate returns");
        assert!(guard < deferred && deferred < refused && refused < returned, "{gate}");
        // Nowhere else: the arm itself never sees a COMMIT under a card.
        assert_eq!(body.matches("commit_deferred(").count(), 1);
    }

    /// The RESTORE card's words (`backup::restore_card`, the text
    /// `firmware/src/backup.rs::restore_staged` hands to
    /// `show_change_approval`) read whole on every panel at their widest:
    /// 256 pairings, 8 identities emptied, 64 personas added (the
    /// T-Display's registry), in every combination the design names. The
    /// first line drops to the small font when the body font is too wide,
    /// as `show_titled_approval` does; the second is always small. Both
    /// inside the span clear of the tags. The export card's summary
    /// (`backup::export_summary`, under "Export backup?") likewise, with and
    /// without personas, at the widest counts a board can hold.
    #[test]
    fn the_restore_card_fits_every_panel_at_its_widest() {
        use heartwood_common::backup::{export_summary, restore_card};
        let mut cards: Vec<String> = [
            (256, 0, 0),
            (256, 8, 0),
            (0, 8, 0),
            (1, 1, 0),
            (0, 1, 0),
            (256, 8, 64),
            (256, 0, 64),
            (0, 8, 64),
            (0, 0, 64),
            (1, 1, 1),
            (0, 0, 1),
            (1, 0, 1),
            (0, 1, 1),
        ]
        .into_iter()
        .map(|(slots, emptied, added)| restore_card(slots, emptied, added).expect("a card"))
        .collect();
        for personas in [None, Some(0), Some(64)] {
            for notes in [0, 16] {
                for unread in [0, 9, 99, 100, u32::MAX] {
                    if personas.is_none() && unread > 99 {
                        continue; // version 1 never had more than the locker's 16 notes to miss
                    }
                    cards.push(format!("Export backup?\n{}", export_summary(8, 256, personas, notes, unread)));
                }
            }
        }
        for (w, h) in [(128, 64), (240, 135), (172, 320), (320, 172)] {
            let l = Layout::new(w, h);
            let (left, right) = l.text_span(None);
            for card in &cards {
                let mut lines = card.lines();
                let (first, second) = (lines.next().unwrap(), lines.next().unwrap());
                assert!(lines.next().is_none(), "{card:?}: two lines at most");
                let first_font = if first.len() as i32 * Layout::glyph_w(l.font_body()) <= l.w - l.sx(4) {
                    l.font_body()
                } else {
                    l.font_small()
                };
                for (text, font) in [(first, first_font), (second, l.font_small())] {
                    let width = text.len() as i32 * Layout::glyph_w(font);
                    let x = l.center_x(width);
                    assert!(x >= left && x + width <= right, "{text:?} leaves the span on {w}x{h}: {x}..{} of {left}..{right}", x + width);
                }
            }
        }
    }

    /// A FULL ACCESS card the one-card rule closes draws its refusal whether
    /// or not it reached the screen (review round 3, S1), and so does one
    /// that closes unopened for any other reason (F2): the `Refused` arm
    /// of `resolve_button_card` comes before the arm that keeps a queued
    /// card silent. The words are the preview's, and they read whole on
    /// every panel: the title at the body font or larger, the hint in the
    /// small font, both inside the status card's margins.
    #[test]
    fn the_full_access_refusal_is_drawn_for_every_closed_card_and_fits_every_panel() {
        let relay = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/relay.rs")).unwrap();
        let start = relay.find("\nfn resolve_button_card(").expect("resolve_button_card");
        let body = &relay[start..start + relay[start..].find("\n}\n").unwrap()];
        let refused = body
            .find("CardTick::Refused(_) => show_full_access_blocked(ctx),")
            .expect("an unguarded Refused arm draws the refusal");
        let silent = body.find("_ if index != 0 => {}").expect("the arm that keeps a queued card silent");
        assert!(refused < silent, "a queued FULL ACCESS card would close without a refusal");
        // Closed unopened for any other reason (expired in the queue): the
        // same refusal (review round 3, F2).
        let unopened = body
            .find("_ if full_access_unopened => show_full_access_blocked(ctx),")
            .expect("an unopened FULL ACCESS card draws the refusal whatever closed it");
        assert!(unopened < silent, "a FULL ACCESS card expired in the queue would close without a refusal");
        assert!(!body.contains("opened_at.is_some()"), "the refusal is drawn only for an opened card");

        // A LINK card's refusal (site links design 4.4) has its own arm,
        // before the FULL ACCESS one, so its words are its own.
        let link = body
            .find("CardTick::Refused(_) if blocked.is_some() => {")
            .expect("a refused LINK card draws its own refusal");
        assert!(link < refused, "a refused LINK card would draw the FULL ACCESS refusal");
        assert!(body[link..refused].contains("show_card_blocked(ctx, title, why);"));

        let fn_body = |name: &str| {
            let start = relay.find(&format!("\nfn {name}(")).unwrap_or_else(|| panic!("{name}"));
            relay[start..start + relay[start..].find("\n}\n").unwrap()].to_string()
        };
        let words = string_literals(&fn_body("show_full_access_blocked"));
        assert_eq!(words, [super::FULL_ACCESS_BLOCKED.0.to_string(), super::FULL_ACCESS_BLOCKED.1.to_string()]);
        let shared = fn_body("show_card_blocked");
        assert!(shared.contains("show_card_not_done(ctx, title, why);"), "the refusal is a NOT DONE card");

        let link_words = super::link_blocked().map(|(_, words)| words);
        for (title, hint) in [super::FULL_ACCESS_BLOCKED].into_iter().chain(link_words) {
            for (w, h) in [(128, 64), (240, 135), (172, 320), (320, 172)] {
                let l = Layout::new(w, h);
                let available = l.w - l.sx(4);
                assert!(title.len() as i32 * Layout::glyph_w(l.font_body()) <= available, "{title:?} drops to the small font on {w}x{h}");
                assert!(hint.len() as i32 * Layout::glyph_w(l.font_small()) <= available, "{hint:?} clips on {w}x{h}");
            }
        }
    }

    /// `oled::show_sign_request` dropped its `_content_preview` and drew "HOLD
    /// TO SIGN" over a kind name, so a destructive card built on it hides what
    /// the hold does. The factory reset card read "HOLD TO SIGN / Factory /
    /// Profile / kind 0" and never showed the word ERASE; the removal-journal
    /// wipe card made the same mistake and cost an owner every key
    /// (2026-08-19). The renderer is gone; this stops it, or a caller of the
    /// old name, coming back. Signing screens use `show_sign_request_as`.
    #[test]
    fn no_card_is_drawn_with_the_preview_dropping_sign_renderer() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src");
        let mut offenders: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(dir).expect("firmware/src is readable") {
            let path = entry.expect("dir entry").path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") || name == "oled.rs" {
                continue;
            }
            let source = std::fs::read_to_string(&path).expect("source is readable");
            for (at, _) in source.match_indices("show_sign_request(") {
                let line = source[..at].lines().count() + 1;
                offenders.push(format!("{name}:{line}"));
            }
        }
        assert!(offenders.is_empty(), "cards drawn with show_sign_request:\n  {}", offenders.join("\n  "));
    }

    /// The factory reset card must say it erases, in words drawn on screen.
    #[test]
    fn factory_reset_card_says_erase() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/provision.rs");
        let source = std::fs::read_to_string(path).expect("provision.rs is readable");
        let start = source.find("pub fn handle_factory_reset(").expect("handle_factory_reset exists");
        let body = &source[start..];
        let card = &body[..body.find("match result").expect("approval result is matched")];
        assert!(card.contains("show_titled_approval("), "factory reset card must use a titled renderer");
        assert!(
            string_literals(card).iter().any(|l| l.contains("ERASE ALL KEYS")),
            "factory reset card must say ERASE ALL KEYS in a drawn string, not a comment"
        );
    }

    /// The identity removal card must say it erases, in words drawn on screen.
    #[test]
    fn identity_removal_card_says_erase() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/provision.rs");
        let source = std::fs::read_to_string(path).expect("provision.rs is readable");
        let start = source.find("pub fn handle_remove(").expect("handle_remove exists");
        let body = &source[start..];
        let region = &body[..body.find("if !matches!(approval").expect("approval result is checked")];
        assert!(region.contains("show_titled_approval("), "removal card must use a titled renderer");
        assert!(
            string_literals(region).iter().any(|l| l.starts_with("ERASE slot")),
            "removal card must say ERASE slot N in a drawn string"
        );
    }

    /// Every double-quoted literal in `region`, returned without its quotes.
    /// Escaped quotes are skipped so `\"` does not end a literal early.
    fn string_literals(region: &str) -> Vec<String> {
        let bytes: Vec<char> = region.chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == '"' {
                let mut j = i + 1;
                let mut lit = String::new();
                while j < bytes.len() && bytes[j] != '"' {
                    if bytes[j] == '\\' && j + 1 < bytes.len() {
                        lit.push(bytes[j]);
                        j += 1;
                    }
                    lit.push(bytes[j]);
                    j += 1;
                }
                out.push(lit);
                i = j + 1;
            } else {
                i += 1;
            }
        }
        out
    }
}

#[cfg(test)]
mod cable_card_tests {
    use heartwood_common::phone_unlock::{cable_frame_claim, CableClaim};
    use heartwood_common::types::{cable_frame_card, CableCard, FRAME_TYPE_PHONE_UNLOCK_CMD};
    use std::collections::HashMap;

    /// relay.rs helpers that take the whole context but only look after the
    /// screen's ownership; any other call handed bare `ctx` could reach the
    /// buttons.
    const SCREEN_HELPERS: &[&str] = &[
        "cable_card_refused",
        "approval_card_open",
        "screen_busy",
        "release_card_screen_hold",
        "hold_card_screen",
        "interrupt_held_result",
    ];

    /// Whether an arm's text can reach the button: `ctx.buttons`, the
    /// button module's globals, or a call (other than a screen helper) that
    /// is handed the whole context.
    fn reaches_button(text: &str) -> Option<String> {
        if text.contains("ctx.buttons") {
            return Some("ctx.buttons".into());
        }
        if text.contains("crate::button::") {
            return Some("crate::button::".into());
        }
        let bytes = text.as_bytes();
        let mut from = 0;
        while let Some(at) = text[from..].find("ctx") {
            let i = from + at;
            from = i + 3;
            let before = text[..i].trim_end();
            let after = text[i + 3..].trim_start();
            let bare = (before.ends_with('(') || before.ends_with(','))
                && (after.starts_with(',') || after.starts_with(')'))
                && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'));
            if !bare {
                continue;
            }
            // The function this argument list belongs to.
            let mut depth = 0i32;
            let mut open = None;
            for (j, c) in text[..i].char_indices().rev() {
                match c {
                    ')' => depth += 1,
                    '(' if depth == 0 => {
                        open = Some(j);
                        break;
                    }
                    '(' => depth -= 1,
                    _ => {}
                }
            }
            let name: String = open
                .map(|j| {
                    text[..j]
                        .chars()
                        .rev()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect()
                })
                .unwrap_or_default();
            let short = name.rsplit("::").next().unwrap_or(&name);
            if !SCREEN_HELPERS.contains(&short) {
                return Some(format!("{name}(ctx)"));
            }
        }
        None
    }

    /// Every arm of the WiFi loop's USB dispatch (relay.rs `poll_usb_frame`)
    /// that can reach the button may raise a card of its own, and a card
    /// answered with a relay card waiting leaves a hold that card would read
    /// as its own approval. So each such frame must be classified as
    /// card-raising in `types::cable_frame_card`, which the loop refuses
    /// "approval on screen" (or, for recovery frames, takes the screen over
    /// from) while a relay card is up; and the fall-through arm must not
    /// reach the button at all. Scans the source, so a new arm is covered the
    /// day it lands.
    #[test]
    fn every_cable_frame_handed_the_buttons_is_refused_under_a_relay_card() {
        let types = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../common/src/types.rs")).unwrap();
        let consts: HashMap<String, u8> = types
            .lines()
            .filter_map(|l| {
                let rest = l.trim().strip_prefix("pub const ")?;
                let (name, value) = rest.split_once(": u8 = ")?;
                let hex = value.split(';').next()?.trim().strip_prefix("0x")?;
                Some((name.to_string(), u8::from_str_radix(hex, 16).ok()?))
            })
            .collect();
        let relay = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/relay.rs")).unwrap();
        let start = relay.find("fn poll_usb_frame(").expect("poll_usb_frame is in relay.rs");
        let body = &relay[start..start + relay[start..].find("\n}\n").unwrap()];
        let dispatch = &body[body.find("    match frame.frame_type {").expect("the dispatch match")..];
        // Arms start at eight spaces of indent with a frame name, or the
        // fall-through `other =>`; each runs to the next.
        let mut arms: Vec<String> = Vec::new();
        for line in dispatch.lines().skip(1) {
            if line.starts_with("        FRAME_TYPE_") || line.starts_with("        other =>") {
                arms.push(String::new());
            }
            if let Some(arm) = arms.last_mut() {
                arm.push_str(line);
                arm.push('\n');
            }
        }
        let mut checked = 0;
        let mut saw_fallthrough = false;
        for arm in &arms {
            let reach = reaches_button(arm);
            if arm.starts_with("        other =>") {
                saw_fallthrough = true;
                assert_eq!(reach, None, "the fall-through arm reaches the button");
                continue;
            }
            let pattern = &arm[..arm.find("=>").expect("an arm has =>")];
            for name in pattern
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .filter(|w| w.starts_with("FRAME_TYPE_"))
            {
                let value = *consts.get(name).unwrap_or_else(|| panic!("{name} not in types.rs"));
                checked += 1;
                if let Some(how) = &reach {
                    assert_ne!(cable_frame_card(value), CableCard::Never, "{name} reaches the button via {how}");
                }
            }
        }
        assert!(saw_fallthrough, "the fall-through arm was not found");
        assert!(checked >= 35, "scan found {checked} frames: the parser has drifted");

        // The phone commands split: only a valid enrolment raises a card.
        let pk = "ab".repeat(32);
        let enrol = format!(r#"{{"op":"enrol","enrol_pubkey":"{pk}"}}"#);
        assert_eq!(cable_frame_claim(FRAME_TYPE_PHONE_UNLOCK_CMD, enrol.as_bytes(), None), CableClaim::Card);
        for other in [r#"{"op":"list"}"#, r#"{"op":"revoke","id":1}"#, r#"{"op":"set_announce_operator","on":false}"#] {
            assert_eq!(cable_frame_claim(FRAME_TYPE_PHONE_UNLOCK_CMD, other.as_bytes(), None), CableClaim::Free, "{other}");
        }
    }

    /// A cable recovery frame takes the screen from the relay cards only
    /// once it will actually raise its card: never before the dispatch, only
    /// in a recovery arm, after that arm's checks (inside their `Some`) and
    /// before the card itself. A garbage OTA_BEGIN every second from any
    /// host used to cancel every relay card, because the takeover fired on
    /// the frame type alone. And the takeover never lets a held result go.
    #[test]
    fn a_recovery_frame_takes_the_screen_only_straight_before_its_card() {
        let types = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../common/src/types.rs")).unwrap();
        let consts: HashMap<String, u8> = types
            .lines()
            .filter_map(|l| {
                let rest = l.trim().strip_prefix("pub const ")?;
                let (name, value) = rest.split_once(": u8 = ")?;
                let hex = value.split(';').next()?.trim().strip_prefix("0x")?;
                Some((name.to_string(), u8::from_str_radix(hex, 16).ok()?))
            })
            .collect();
        let relay = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/relay.rs")).unwrap();
        let start = relay.find("fn poll_usb_frame(").expect("poll_usb_frame is in relay.rs");
        let body = &relay[start..start + relay[start..].find("\n}\n").unwrap()];
        let split = body.find("    match frame.frame_type {").expect("the dispatch match");
        let take = "take_screen_for_recovery(ctx, sessions)";
        assert!(!body[..split].contains(take), "the screen is taken before the handler has checked the frame");

        let mut arms: Vec<String> = Vec::new();
        for line in body[split..].lines().skip(1) {
            if line.starts_with("        FRAME_TYPE_") || line.starts_with("        other =>") {
                arms.push(String::new());
            }
            if let Some(arm) = arms.last_mut() {
                arm.push_str(line);
                arm.push('\n');
            }
        }
        let mut taken = Vec::new();
        for arm in &arms {
            let pattern = &arm[..arm.find("=>").expect("an arm has =>")];
            let frames: Vec<u8> = pattern
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .filter(|w| w.starts_with("FRAME_TYPE_"))
                .map(|name| *consts.get(name).unwrap_or_else(|| panic!("{name} not in types.rs")))
                .collect();
            let recovery = frames
                .iter()
                .all(|&t| matches!(cable_frame_card(t), CableCard::Recovery | CableCard::RecoveryIfOperatorKept));
            let Some(at) = arm.find(take) else {
                assert!(!recovery || frames.is_empty(), "a recovery arm never takes the screen:\n{arm}");
                continue;
            };
            assert!(recovery && !frames.is_empty(), "a non-recovery arm takes the screen:\n{arm}");
            assert_eq!(arm.matches(take).count(), 1, "one takeover per arm:\n{arm}");
            // After the checks, inside their `Some`.
            if let Some(check) = arm.find("::check_") {
                assert!(check < at, "the screen is taken before the checks:\n{arm}");
                assert!(arm[..check].contains("if let Some("), "the checks' answer is not what gates the takeover:\n{arm}");
            }
            // Before the card.
            let card = ["::confirm_", "::handle_factory_reset("]
                .iter()
                .filter_map(|c| arm.find(c))
                .min()
                .unwrap_or_else(|| panic!("no card after the takeover:\n{arm}"));
            assert!(at < card, "the card goes up before the screen is taken:\n{arm}");
            taken.extend(frames);
        }
        taken.sort_unstable();
        let mut expected: Vec<u8> = (0..=u8::MAX)
            .filter(|&t| matches!(cable_frame_card(t), CableCard::Recovery | CableCard::RecoveryIfOperatorKept))
            .collect();
        expected.sort_unstable();
        assert_eq!(taken, expected, "every recovery frame, and only those, takes the screen");
        // A SET_NET_CONFIG that changes the operator is an ordinary card:
        // its arm takes the screen only for a recovery claim.
        let set = arms.iter().find(|a| a.starts_with("        FRAME_TYPE_SET_NET_CONFIG")).unwrap();
        assert!(set.contains("if claim == heartwood_common::phone_unlock::CableClaim::Recovery"), "{set}");
        // Nothing else in relay.rs takes the screen.
        assert_eq!(relay.matches(take).count(), arms.iter().filter(|a| a.contains(take)).count());

        // The takeover leaves a held result alone.
        let def = relay.find("fn take_screen_for_recovery(").expect("take_screen_for_recovery");
        let def_body = &relay[def..def + relay[def..].find("\n}\n").unwrap()];
        let imp = relay.find("RecoveryScreen for RelayScreen").expect("the RecoveryScreen impl");
        let imp_body = &relay[imp..imp + relay[imp..].find("\n}\n").unwrap()];
        for text in [def_body, imp_body] {
            assert!(!text.contains("card_screen_hold"), "a takeover touches the held result:\n{text}");
        }
    }

    /// A recovery takeover answers every relay card Expired
    /// (`resolve_button_card(.., &CardTick::Expired)`) and must leave a held
    /// result, such as "Not sent / revoke id N", standing. So nothing on the
    /// resolve paths may hold, replace or release a result screen except
    /// behind an approval: a guard naming `Approved` within the three lines
    /// before, or an arm of `EnrolResult::Done`/`NotSent`/`NotAdded`, which
    /// `enrol_result` never returns for an expiry (common's
    /// `an_expired_enrol_card_holds_no_result`).
    #[test]
    fn an_expired_relay_card_never_touches_a_held_result() {
        let relay = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/relay.rs")).unwrap();
        const TOUCHES: &[&str] = &["show_and_hold(", "hold_card_screen(", "release_card_screen_hold(", "card_screen_hold"];
        const PRESSED_ARMS: &[&str] = &["EnrolResult::Done", "EnrolResult::NotSent", "EnrolResult::NotAdded"];
        let mut guarded = 0;
        for name in ["resolve_button_card", "resolve_receive_card", "resolve_phone_enrol_card"] {
            let start = relay
                .find(&format!("\nfn {name}("))
                .unwrap_or_else(|| panic!("{name} is in relay.rs"));
            let body = &relay[start..start + relay[start..].find("\n}\n").unwrap()];
            let lines: Vec<&str> = body.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if !TOUCHES.iter().any(|t| code.contains(t)) {
                    continue;
                }
                let context = &lines[i.saturating_sub(3)..=i];
                let ok = context.iter().any(|l| {
                    let l = l.split("//").next().unwrap_or("");
                    l.contains("Approved") || PRESSED_ARMS.iter().any(|arm| l.trim_start().starts_with(arm))
                });
                assert!(ok, "{name} touches a held result outside an approval:\n{}", context.join("\n"));
                guarded += 1;
            }
        }
        // The enrol card's pressed results do hold; if none is found the
        // scan has lost its way.
        assert!(guarded >= 3, "found {guarded} guarded holds: the scan has drifted");
    }

    #[test]
    fn the_scan_sees_every_way_to_the_button() {
        assert!(reaches_button("x(usb, ctx.nvs, ctx.buttons)").is_some());
        assert!(reaches_button("crate::net_config_store::handle_get_net_config(usb, ctx)").is_some());
        assert!(reaches_button("handle(ctx, usb)").is_some());
        assert!(reaches_button("if crate::button::hold_ms() > 0 {}").is_some());
        assert_eq!(reaches_button("if cable_card_refused(ctx) {}"), None);
        assert_eq!(reaches_button("release_card_screen_hold(ctx, None)"), None);
        assert_eq!(reaches_button("x(usb, ctx.nvs, ctx.network_runtime)"), None);
        assert_eq!(reaches_button("let ctxs = 1; f(my_ctx)"), None);
    }
}

#[cfg(test)]
mod enrol_card_tests {
    use super::*;
    use std::collections::HashSet;

    fn lit(draw: impl Fn(&mut SimulatorDisplay<Rgb565>), w: u32, h: u32) -> Vec<Point> {
        let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(w, h));
        d.clear(BG).ok();
        draw(&mut d);
        d.bounding_box()
            .points()
            .filter(|p| d.get_pixel(*p) != BG)
            .collect()
    }

    /// Every piece of the enrol card, drawn alone, shares no pixel with any
    /// other or with a button tag, and stays inside the span clear of the
    /// tags, on every panel and orientation, on every page, with the longest
    /// label and the widest words. The countdown bar is one of the pieces.
    #[test]
    fn the_enrol_card_never_overprints_a_tag_or_itself() {
        let widest: [&str; phone_unlock::REQUEST_CODE_WORDS] =
            ["abstract", "accident", "acoustic", "absolute", "activity"];
        let boards = [
            (128u32, 64u32, Some(HELTEC_TAGS)),
            (128, 64, Some(HELTEC_FLIPPED_TAGS)),
            (240, 135, Some(TDISPLAY_TAGS)),
            (172, 320, None),
            (320, 172, None),
        ];
        for (w, h, tags) in boards {
            let l = Layout::new(w as i32, h as i32);
            let side = tags.map(|t| t.side);
            for label in ["phone", "Pixel 8", "WWWWWWWWWWWWWWWW"] {
                // Every page, before and after the gate (the hint differs).
                for (page, elapsed, armed) in [(0, 0, false), (1, 4, false), (2, 8, false), (0, 12, true), (2, 44, true)] {
                    assert_eq!(phone_unlock::enrol_page(elapsed), page);
                    let items = enrol_items(&l, tags, &widest, label, elapsed, armed);
                    let mut layers: Vec<(String, Vec<Point>)> = items
                        .into_iter()
                        .map(|item| (item.0.clone(), lit(move |d| draw_item(d, &item), w, h)))
                        .collect();
                    let bar_l = l;
                    layers.push(("countdown bar".into(), lit(move |d| draw_enrol_bar(d, &bar_l, side, 45, 45), w, h)));
                    let (left, right) = l.text_span(side);
                    for (text, points) in &layers {
                        assert!(!points.is_empty(), "{w}x{h}: {text:?} drew nothing");
                        assert!(
                            points.iter().all(|p| p.x >= left && p.x < right && p.y >= 0 && p.y < h as i32),
                            "{w}x{h}: {text:?} leaves the span clear of the tags"
                        );
                    }
                    if let Some(tags) = tags {
                        for (text, colour, p) in tag_items(&l, tags) {
                            let font = l.font_small();
                            let t = text.clone();
                            layers.push((text, lit(move |d| { Text::new(&t, p, style(font, colour)).draw(d).ok(); }, w, h)));
                        }
                    }
                    let sets: Vec<HashSet<Point>> = layers.iter().map(|(_, points)| points.iter().copied().collect()).collect();
                    for i in 0..layers.len() {
                        for j in i + 1..layers.len() {
                            let clash = layers[i].1.iter().find(|p| sets[j].contains(p));
                            assert!(
                                clash.is_none(),
                                "{w}x{h} label {label:?} page {page}: {:?} and {:?} meet at {clash:?}",
                                layers[i].0,
                                layers[j].0
                            );
                        }
                    }
                }
            }
        }
    }

    /// On the Heltec the words are 12 px letters (FONT_6X10 at 2x), twice
    /// the old card's, with a clear row between every piece of the card.
    #[test]
    fn the_heltec_enrol_words_are_twice_the_old_size() {
        let l = Layout::new(128, 64);
        let rows = |item: Item| {
            let ys: Vec<i32> = lit(move |d| draw_item(d, &item), 128, 64).iter().map(|p| p.y).collect();
            (*ys.iter().min().unwrap(), *ys.iter().max().unwrap())
        };
        let items = enrol_items(&l, Some(HELTEC_TAGS), &["bight", "jury", "ok", "ok", "ok"], "phone", 0, false);
        let word = items.iter().find(|i| i.0 == "bight").unwrap().clone();
        assert_eq!((word.1.character_size.width, word.2), (6, 2));
        // Ascender to descender: 18 rows, where the old card's words had 9.
        let (top, bottom) = rows(word);
        assert_eq!(bottom - top + 1, 18);
        // One piece per row band: the place numbers share their word's rows
        // and the marker shares the seconds' row.
        let mut spans: Vec<(i32, i32)> =
            items.into_iter().filter(|i| i.0 != "1" && i.0 != "2" && i.0 != "1-2 of 5").map(rows).collect();
        spans.sort();
        for pair in spans.windows(2) {
            assert!(pair[1].0 > pair[0].1 + 1, "no clear row between {pair:?}");
        }
    }

    /// PHONE ADDED: the check code at the card words' size, every line on
    /// the panel and apart from the others and the header's rule.
    #[test]
    fn phone_added_keeps_its_lines_apart_on_every_panel() {
        for (w, h) in [(128u32, 64u32), (240, 135), (172, 320), (320, 172)] {
            let l = Layout::new(w as i32, h as i32);
            let items = phone_added_items(&l, "9B6 164", u32::MAX);
            assert_eq!(items[2].2, l.card_word_font(None).1, "{w}x{h}");
            let mut layers: Vec<(String, Vec<Point>)> =
                items.into_iter().map(|item| (item.0.clone(), lit(move |d| draw_item(d, &item), w, h))).collect();
            let rule_y = l.sy(14);
            layers.push(("rule".into(), (0..w as i32).map(|x| Point::new(x, rule_y)).collect()));
            for (text, points) in &layers {
                assert!(points.iter().all(|p| p.x >= 0 && p.x < w as i32 && p.y >= 0 && p.y < h as i32), "{w}x{h} {text}");
            }
            let sets: Vec<HashSet<Point>> = layers.iter().map(|(_, points)| points.iter().copied().collect()).collect();
            for i in 0..layers.len() {
                for j in i + 1..layers.len() {
                    let near = layers[i].1.iter().find(|p| (-1..=1).any(|dy| sets[j].contains(&Point::new(p.x, p.y + dy))));
                    assert!(near.is_none(), "{w}x{h}: {:?} and {:?} touch at {near:?}", layers[i].0, layers[j].0);
                }
            }
        }
    }

    /// The Heltec's top line holds 20 small-font characters clear of "<PRG",
    /// the value common's enrol_card tests pin.
    #[test]
    fn the_heltec_top_line_width_is_what_common_pins() {
        let l = Layout::new(128, 64);
        assert_eq!(l.span_chars(Some(TagSide::Left), l.font_small()), 20);
        let card = phone_unlock::enrol_card(
            &phone_unlock::request_words(&[0xAB; 32]),
            "WWWWWWWWWWWWWWWW",
            l.span_chars(Some(TagSide::Left), l.font_small()),
            0,
        );
        assert_eq!(card.top.len(), 20);
    }

    /// The layout's longest word and marker are the word list's and the
    /// marker function's, so the card can never be sized for less than it
    /// draws.
    #[test]
    fn the_layout_is_sized_for_the_longest_word_and_marker() {
        assert_eq!(Layout::LONGEST_WORD as usize, heartwood_common::spoken_words::WORDLIST_MAX_LEN);
        assert_eq!(Layout::ENROL_MARKER_CHARS as usize, phone_unlock::ENROL_MARKER_MAX_CHARS);
        let longest = (0..phone_unlock::ENROL_PAGES).map(|p| phone_unlock::enrol_page_marker(p).len()).max();
        assert_eq!(longest, Some(phone_unlock::ENROL_MARKER_MAX_CHARS));
    }

    /// The login code, at its longest (8 digits), sits clear of the
    /// requester line above and the countdown bar below, inside the panel, on
    /// every board. Rows are baselines: the body font's ink ends at its
    /// baseline, the code's ink spans `font.baseline` rows above its own.
    #[test]
    fn login_code_fits_between_requester_and_countdown_on_every_panel() {
        for (w, h) in [(128, 64), (240, 135), (172, 320), (320, 172)] {
            let l = Layout::new(w, h);
            let scale = l.word_scale();
            let font = l.font_large();
            let width = bigtext::scaled_text_width("88888888", font, scale);
            let x = l.center_x(width);
            assert!(x >= 0 && x + width <= l.w, "{w}x{h}: code width {width}");
            let baseline = l.sy(46);
            let top = baseline - font.baseline as i32 * scale;
            let bottom = baseline + (font.character_size.height as i32 - font.baseline as i32 - 1) * scale;
            assert!(top > l.sy(25) + 1, "{w}x{h}: code ink starts at {top}, requester ends {}", l.sy(25));
            assert!(bottom < l.sy(52), "{w}x{h}: code ink ends at {bottom}, bar starts {}", l.sy(52));
        }
    }

    /// The heading of a login that also grants an identity says LOG IN and
    /// fits the header on every panel, with the code still on the card.
    #[test]
    fn the_login_allow_as_heading_fits_every_panel() {
        let heading = heartwood_common::encoding::card_heading("LOG IN AS", "?abcdefgh-long-label");
        assert!(heading.starts_with("LOG IN AS "), "{heading}");
        assert!(heading.chars().count() <= heartwood_common::encoding::HEADING_CHARS, "{heading}");
        for (w, h) in [(128, 64), (240, 135), (172, 320), (320, 172)] {
            let l = Layout::new(w, h);
            let width = heading.chars().count() as i32 * Layout::glyph_w(l.font_header());
            // Never wider than the longest heading these cards already carry
            // (REMEMBER AS <id>?), which is what the panel is sized against;
            // the narrow portrait panel clips that one too.
            let existing = heartwood_common::encoding::card_heading("REMEMBER AS", "?abcdefgh-long-label");
            let existing_width = existing.chars().count() as i32 * Layout::glyph_w(l.font_header());
            assert!(width <= existing_width, "{w}x{h}: {width} > {existing_width}");
            if l.sx(2) + existing_width <= l.w {
                assert!(l.sx(2) + width <= l.w, "{w}x{h}: heading is {width} wide");
            }
        }
    }

    /// PHONE ADDED fits its longest id on the narrowest panel.
    #[test]
    fn phone_added_fits_the_narrowest_panel() {
        let l = Layout::new(128, 64);
        let hint = format!("else revoke {}", u32::MAX);
        assert!(hint.len() <= l.chars_per_line(l.font_small()), "{hint}");
        let (font, scale) = l.card_word_font(None);
        assert!(bigtext::scaled_text_width("9B6 164", font, scale) <= l.w - l.sx(4));
    }
}

#[cfg(test)]
mod full_access_card_tests {
    use super::*;
    use heartwood_common::owner_pairing::{self as op, Style};
    use std::collections::HashSet;

    const PANELS: [(u32, u32); 4] = [(128, 64), (240, 135), (172, 320), (320, 172)];
    const LONG_LABEL: &str = "WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW";

    fn lit(draw: impl Fn(&mut SimulatorDisplay<Rgb565>), w: u32, h: u32) -> Vec<Point> {
        let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(w, h));
        d.clear(BG).ok();
        draw(&mut d);
        d.bounding_box().points().filter(|p| d.get_pixel(*p) != BG).collect()
    }

    fn act_as(real_name: bool) -> Vec<String> {
        if real_name {
            vec![op::NATURAL_PERSON.to_string(), "persona".to_string()]
        } else {
            vec!["persona".to_string()]
        }
    }

    /// Every piece on `layers` lit, inside the panel and the span, and no
    /// two meeting.
    fn assert_apart(w: u32, h: u32, what: &str, layers: &[(String, Vec<Point>)]) {
        let l = Layout::new(w as i32, h as i32);
        let (left, right) = l.text_span(None);
        for (text, points) in layers {
            assert!(!points.is_empty(), "{w}x{h} {what}: {text:?} drew nothing");
            assert!(
                points.iter().all(|p| p.y >= 0 && p.y < h as i32 && (text == "header bar" || (p.x >= left && p.x < right))),
                "{w}x{h} {what}: {text:?} leaves the panel or the span"
            );
        }
        let sets: Vec<HashSet<Point>> = layers.iter().map(|(_, points)| points.iter().copied().collect()).collect();
        for i in 0..layers.len() {
            for j in i + 1..layers.len() {
                let clash = layers[i].1.iter().find(|p| sets[j].contains(p));
                assert!(clash.is_none(), "{w}x{h} {what}: {:?} and {:?} meet at {clash:?}", layers[i].0, layers[j].0);
            }
        }
    }

    /// The fit question spec 4.2 leaves for review: at the panel's own
    /// small font, does the whole card (header, label, five words on three
    /// lines, scope, style line(s), hold line) fit one screen above the
    /// countdown? Not on the Heltec or the T-Display, which is why the words
    /// page at rest and the label moves to the hold screen. This
    /// test is the record: if a font or panel change ever made it fit, it
    /// fails, and the one-screen layout should be reconsidered.
    #[test]
    fn the_whole_card_does_not_fit_one_screen_at_the_current_font() {
        let fits = |w: i32, h: i32, style: Style| {
            let l = Layout::new(w, h);
            let g = l.full_access_geometry();
            let all_lines = op::full_access_card("x", 24, &[1; 32], &act_as(false), style).lines().len() as i32 - 1;
            g.bar.3 + l.s(1) + all_lines * Layout::glyph_h(l.font_small()) < g.countdown.1
        };
        // The Heltec, the panel the card was written for, and the
        // T-Display: neither style.
        for (w, h) in [(128, 64), (240, 135)] {
            for style in [Style::Everyday, Style::Careful] {
                assert!(!fits(w, h, style), "{w}x{h} {style:?}");
            }
        }
        // The C6, either way up, would take either. One layout everywhere,
        // so the card reads the same on every board.
        for (w, h) in [(172, 320), (320, 172)] {
            assert!(fits(w, h, Style::Everyday) && fits(w, h, Style::Careful), "{w}x{h}");
        }
    }

    /// What the card keeps at rest (one words line, then scope, style lines
    /// and hint) fits under the inverted header and above the countdown on
    /// every panel, for both styles, without shortening a fixed line, and the
    /// words line holds two of the longest words.
    #[test]
    fn the_resting_card_fits_every_panel_in_both_styles() {
        for (w, h) in PANELS {
            let l = Layout::new(w as i32, h as i32);
            let g = l.full_access_geometry();
            let (left, right) = l.text_span(None);
            assert!(Layout::FULL_ACCESS_WORD_LINE_CHARS * Layout::glyph_w(g.word_font) <= right - left, "{w}x{h}");
            assert!(g.word_font.character_size.width >= l.font_small().character_size.width);
            for style in [Style::Everyday, Style::Careful] {
                let rest = 2 + style.card_lines().len();
                assert!(l.full_access_fits(rest, Layout::FULL_ACCESS_LINE_CHARS), "{w}x{h} {style:?}");
                let card = op::full_access_card(LONG_LABEL, l.span_chars(None, l.font_small()), &[1; 32], &act_as(true), style);
                for line in card.lines().iter().skip(2 + op::PAIR_WORD_PAGES) {
                    assert!(line.len() as i32 <= Layout::FULL_ACCESS_LINE_CHARS, "{line:?}");
                }
                assert!(op::COMPARE_LINE.len() as i32 <= Layout::FULL_ACCESS_LINE_CHARS);
            }
        }
        // The Heltec's span holds exactly the longest fixed line.
        let heltec = Layout::new(128, 64);
        assert_eq!(heltec.span_chars(None, heltec.font_small()) as i32, Layout::FULL_ACCESS_LINE_CHARS);
    }

    #[test]
    fn the_resting_card_never_overprints_itself() {
        let long = longest_pair_words();
        for (w, h) in PANELS {
            for style in [Style::Everyday, Style::Careful] {
                for real_name in [false, true] {
                    for page in 0..op::PAIR_WORD_PAGES {
                        for armed in [false, true] {
                            let l = Layout::new(w as i32, h as i32);
                            let items = full_access_items(&l, &long, &act_as(real_name), style, 45, page, armed);
                            let mut layers: Vec<(String, Vec<Point>)> = items
                                .into_iter()
                                .map(|item| (item.0.clone(), lit(move |d| draw_item(d, &item), w, h)))
                                .collect();
                            layers.push(("header bar".into(), lit(move |d| draw_full_access_header(d, &l), w, h)));
                            layers.push(("countdown bar".into(), lit(move |d| draw_full_access_bar(d, &l, 45, 45), w, h)));
                            assert_apart(w, h, &format!("{style:?} page {page} armed {armed}"), &layers);
                            // The lines are the card's own, word for word.
                            let lines: Vec<String> = layers.iter().map(|(t, _)| t.clone()).collect();
                            assert_eq!(lines[0], op::pair_word_line(&long, page));
                            assert!(lines.contains(&phone_unlock::enrol_page_marker(page).to_string()));
                            assert!(lines.contains(&op::full_access_hint(armed).to_string()));
                            assert_eq!(lines.contains(&op::HOLD_LINE.to_string()), armed, "no hold offered before the gate");
                            assert!(lines.contains(&if real_name { op::SCOPE_PERSONA_AND_REAL_NAME } else { op::SCOPE_PERSONA_ONLY }.to_string()));
                            for line in style.card_lines() {
                                assert!(lines.contains(&line.to_string()), "{w}x{h}: {line:?} missing");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_hold_screen_shows_the_label_and_all_five_longest_words_whole() {
        let words = longest_pair_words();
        assert!(words.iter().all(|w| w.len() == 8));
        for (w, h) in PANELS {
            for label in ["My Signet", LONG_LABEL] {
                let l = Layout::new(w as i32, h as i32);
                let items = full_access_hold_items(&l, label, &words);
                assert_eq!(items.len(), 1 + op::PAIR_WORD_PAGES);
                for page in 0..op::PAIR_WORD_PAGES {
                    assert_eq!(items[1 + page].0, op::pair_word_line(&words, page));
                }
                let mut layers: Vec<(String, Vec<Point>)> = items
                    .into_iter()
                    .map(|item| (item.0.clone(), lit(move |d| draw_item(d, &item), w, h)))
                    .collect();
                layers.push(("header bar".into(), lit(move |d| draw_full_access_header(d, &l), w, h)));
                layers.push(("hold bar".into(), lit(move |d| draw_full_access_hold_bar(d, &l, 100), w, h)));
                assert_apart(w, h, &format!("hold screen {label:?}"), &layers);
            }
        }
        // On the Heltec the words are in the header font (6x10), larger than
        // the card's small-font lines.
        let heltec = Layout::new(128, 64).full_access_hold_geometry();
        assert_eq!(heltec.word_font.character_size.width, 6);
    }

    /// The header is cut out of a filled bar: every pixel of its text is
    /// background, inside the bar, and the bar around it is lit.
    #[test]
    fn the_header_is_inverted() {
        for (w, h) in PANELS {
            let l = Layout::new(w as i32, h as i32);
            let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(w, h));
            d.clear(BG).ok();
            draw_full_access(&mut d, &longest_pair_words(), &act_as(false), Style::Everyday, 45, 0, false);
            let g = l.full_access_geometry();
            let hx = l.center_x(op::FULL_ACCESS_HEADER.len() as i32 * Layout::glyph_w(l.font_header()));
            let ink = lit(move |d| { Text::new(op::FULL_ACCESS_HEADER, Point::new(hx, g.header_y), style(l.font_header(), FG)).draw(d).ok(); }, w, h);
            let (bx, by, bw, bh) = g.bar;
            assert!(!ink.is_empty());
            for p in &ink {
                assert!(p.x >= bx && p.x < bx + bw && p.y >= by && p.y < by + bh, "{w}x{h}: header ink {p:?} outside the bar");
                assert_eq!(d.get_pixel(*p), BG, "{w}x{h}: header ink {p:?} is not cut out");
            }
            assert_eq!(d.get_pixel(Point::new(bx, by)), ACCENT, "{w}x{h}: the bar is not filled");
        }
    }

    /// Spec 4.2: no other card may use the inverted FULL ACCESS bar, now or
    /// later. Scans the firmware's sources and this mirror: the header text
    /// and background-coloured (cut-out) text appear only in the FULL ACCESS
    /// builders, and only the FULL ACCESS card's two screens draw that bar.
    ///
    /// A text heuristic, with a known limit (review m10): it catches the
    /// header constant, background-coloured text and calls to the header
    /// builder outside the FULL ACCESS functions, but not an inverted bar
    /// drawn some other way (a filled ACCENT rectangle under FG text, say).
    /// ACCENT fills are everywhere as one-pixel header rules, so a pattern
    /// for them would not separate a bar from a rule. A new full-width
    /// filled header needs a reviewer's eye, or a render check here.
    #[test]
    fn only_the_full_access_card_uses_the_inverted_header() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src");
        let mut sources: Vec<(String, String)> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "rs"))
            .map(|e| (e.path().display().to_string(), std::fs::read_to_string(e.path()).unwrap()))
            .collect();
        sources.push(("ui-preview/src/main.rs".into(), include_str!("main.rs").to_string()));

        // The function a byte offset sits in: the last `fn name` before it.
        fn enclosing_fn(src: &str, at: usize) -> String {
            let head = &src[..at];
            let start = head.rfind("fn ").map(|i| i + 3).unwrap_or(0);
            head[start..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect()
        }
        let allowed_header = ["draw_full_access_header"];
        let allowed_callers = ["show_full_access", "show_full_access_hold", "draw_full_access", "draw_full_access_hold", "the_header_is_inverted"];
        let quoted_header = format!("\"{}\"", op::FULL_ACCESS_HEADER);
        for (path, src) in &sources {
            // This test's own text names what it looks for.
            let src = match src.find("mod full_access_card_tests") {
                Some(at) => &src[..at],
                None => src.as_str(),
            };
            assert!(!src.contains(&quoted_header), "{path}: the FULL ACCESS header is spelt out; use owner_pairing::FULL_ACCESS_HEADER");
            for pattern in ["FULL_ACCESS_HEADER", "text_color(crate::palette::BG)", "text_color(BG)", "style(l.font_header(), BG)", ", BG))"] {
                for (at, _) in src.match_indices(pattern) {
                    let f = enclosing_fn(src, at);
                    assert!(allowed_header.contains(&f.as_str()), "{path}: {pattern} used in {f}, not the FULL ACCESS header");
                }
            }
            for (at, _) in src.match_indices("draw_full_access_header(") {
                if src[..at].ends_with("fn ") {
                    continue; // its own definition
                }
                let f = enclosing_fn(src, at);
                assert!(allowed_callers.contains(&f.as_str()), "{path}: {f} draws the FULL ACCESS bar");
            }
        }
    }
}

#[cfg(test)]
mod link_card_tests {
    use super::*;
    use std::collections::HashSet;

    const PANELS: [(u32, u32); 4] = [(128, 64), (240, 135), (172, 320), (320, 172)];

    fn lit(draw: impl Fn(&mut SimulatorDisplay<Rgb565>), w: u32, h: u32) -> Vec<Point> {
        let mut d = SimulatorDisplay::<Rgb565>::new(Size::new(w, h));
        d.clear(BG).ok();
        draw(&mut d);
        d.bounding_box().points().filter(|p| d.get_pixel(*p) != BG).collect()
    }

    /// Site links design 4.4: every line of the LINK card, the longest of
    /// everything included, is drawn whole inside the panel and the margins
    /// on every panel and orientation, and no two pieces meet.
    #[test]
    fn the_link_card_fits_every_panel_and_never_overprints_itself() {
        for (w, h) in PANELS {
            let l = Layout::new(w as i32, h as i32);
            let (left, right) = l.text_span(None);
            for (name, card) in sample_link_cards() {
                let pieces: Vec<(usize, Vec<Point>)> =
                    (0..5).map(|n| (n, lit(|d| draw_link(d, &card, 18, Some(n)), w, h))).collect();
                for (n, points) in &pieces {
                    assert!(!points.is_empty(), "{w}x{h} {name}: piece {n} drew nothing");
                    assert!(
                        points.iter().all(|p| p.y >= 0 && p.y < h as i32 && p.x >= 0 && p.x < w as i32),
                        "{w}x{h} {name}: piece {n} leaves the panel"
                    );
                    // The header's rule runs edge to edge; its text, and every
                    // other line, stays inside the margins.
                    if (1..4).contains(n) {
                        assert!(
                            points.iter().all(|p| p.x >= left && p.x < right),
                            "{w}x{h} {name}: piece {n} leaves the margins"
                        );
                    }
                }
                let sets: Vec<HashSet<Point>> = pieces.iter().map(|(_, p)| p.iter().copied().collect()).collect();
                for i in 0..pieces.len() {
                    for j in i + 1..pieces.len() {
                        let clash = pieces[i].1.iter().find(|p| sets[j].contains(p));
                        assert!(clash.is_none(), "{w}x{h} {name}: pieces {i} and {j} meet at {clash:?}");
                    }
                }
                let [heading, as_line, scope, from] = link_lines(&l, &card);
                let glyph = |font| Layout::glyph_w(font);
                assert!(l.sx(2) + heading.len() as i32 * glyph(l.font_header()) <= right, "{w}x{h} {name}: {heading}");
                assert!(l.sx(2) + as_line.len() as i32 * glyph(l.font_body()) <= right, "{w}x{h} {name}: {as_line}");
                for line in [&scope, &from] {
                    assert!(l.sx(2) + line.len() as i32 * glyph(l.font_small()) <= right, "{w}x{h} {name}: {line}");
                }
                // The site is the phone's word, never shown as checked.
                assert!(heading.starts_with("LINK ?") && heading.ends_with('?'), "{w}x{h} {name}: {heading}");
                assert!(as_line.starts_with("AS "), "{w}x{h} {name}: {as_line}");
                assert!(from.starts_with("FROM "), "{w}x{h} {name}: {from}");
                if name == "link-other-master" {
                    assert!(as_line.ends_with(" M3"), "{w}x{h}: {as_line}");
                }
                // The scope is drawn whole: a link that may decrypt says so
                // on every panel.
                assert_eq!(scope, card.scope, "{w}x{h} {name}");
                assert!(scope.starts_with("DECRYPT"), "{w}x{h} {name}: {scope}");
            }
        }
    }

    /// What of the site-link glue genuinely cannot move into `common`
    /// (site links design 4.2 to 4.4); the decisions themselves are
    /// `common::site_link`'s, with their own tests. Every LINK card's close
    /// reaches the cooldown in the helper that takes it out of the queue,
    /// before `resolve_button_card` does anything else; stale LINK cards are
    /// refused before the refusal scan; the cable NACKs a site-link copy
    /// before anything is dispatched, in the WiFi loop only; and only a
    /// slot's first-ever bind spends a link's identity grant.
    #[test]
    fn the_site_link_glue_keeps_its_order() {
        let src = |path: &str| {
            std::fs::read_to_string(format!("{}/../firmware/src/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
        };
        let body_of = |src: &str, name: &str| {
            let start = src.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("{name}"));
            src[start..start + src[start..].find("\n}\n").unwrap()].to_string()
        };
        let relay = src("relay.rs");
        let take = body_of(&relay, "take_closed_card");
        let removed = take.find("let card = ctx.button_cards.remove(index);").expect("the card is taken");
        let closed = take.find("site_link::card_closed(&card.key.client_hex, close);").expect("the LINK cooldown");
        assert!(removed < closed && !take[removed..].contains("return"), "a LINK card could close without cooling its phone");
        let resolve = body_of(&relay, "resolve_button_card");
        let first = resolve.find(" = take_closed_card(ctx, index, outcome) else {").expect("taken by the helper");
        assert!(!resolve[..first].contains("button_cards"), "the card is touched before the helper takes it");
        let service = body_of(&relay, "service_button_cards");
        let stale = service.find("site_link::refuse_stale(ctx);").expect("stale LINK cards are refused");
        assert!(stale < service.find("card.refused.is_some()").expect("the refusal scan"));
        assert!(relay.contains("&is_copy,\n                        true,\n"), "the WiFi loop NACKs a cable site link");
        // The USB-bridged loop dispatches a cable site link (its RelayOnly
        // answer is the only one), and never passes `true`.
        let main = src("main.rs");
        assert_eq!(main.matches("transport::handle_encrypted_request(").count(), 1);
        let call = &main[main.find("transport::handle_encrypted_request(").unwrap()..];
        let call = &call[..call.find(");").expect("the call's end")];
        assert!(
            call.trim_end().ends_with("&nip46_handler::is_closed_bundle_copy,\n                        false,"),
            "the USB-bridged loop must pass relay_loop false"
        );
        assert!(!call.contains("true"), "the USB-bridged loop passes no true");

        let transport = body_of(&src("transport.rs"), "handle_encrypted_request");
        let nack = transport.find("site_link::cable_nacks(&request.method, relay_loop)").expect("the cable NACK");
        assert!(nack < transport.find("if is_waiting_copy(").expect("the copy check"));
        assert!(nack < transport.find("nip46_handler::handle_parsed_request(").expect("the dispatch"));
        // The cable NACK is empty and unlogged, so neither log names the method.
        let block = &transport[nack..];
        let block = &block[..block.find("\n    }\n").expect("the NACK block's end")];
        assert!(
            block.ends_with("{\n        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);\n        return;"),
            "the cable site-link NACK must be empty and return at once"
        );
        assert!(!block.contains("log::"), "the cable site-link NACK must not be logged");

        let handler = src("nip46_handler.rs");
        assert_eq!(handler.matches("site_link::take_on_bind(").count(), 1);
        let hook = handler.find("site_link::take_on_bind(").unwrap();
        let first_use = handler.find("ConnectPubkeyClass::FirstUse =>").expect("the first-use arm");
        let unknown = handler.find("ConnectPubkeyClass::Unknown =>").expect("the arm after it");
        assert!(first_use < hook && hook < unknown, "a link's grant must be spent only by a first-ever bind");
        assert!(handler.find("ConnectPubkeyClass::Known =>").unwrap() < first_use);
    }

    /// The firmware draws the card with `show_link_request` from the card's
    /// own lines, at the extension card's rows; this pins the rows the mirror
    /// copies, so the two cannot drift.
    #[test]
    fn the_mirror_uses_the_firmware_rows() {
        let oled = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/oled.rs")).unwrap();
        let start = oled.find("\nfn show_header_body_small(").expect("show_header_body_small");
        let end = start + oled[start + 1..].find("\n}\n").expect("its end");
        let body = &oled[start..end];
        for row in ["l.sy(10)", "l.sy(14)", "l.sy(25)", "l.sy(35)", "l.sy(45)", "draw_countdown_bar(display, seconds_remaining, 30)"] {
            assert!(body.contains(row), "show_header_body_small no longer has {row}");
        }
        let link = oled.find("pub fn show_link_request(").expect("show_link_request");
        assert!(oled[link..].contains("l.span_chars(None, l.font_header())"), "the link card lines are cut to the span");
    }
}

#[cfg(test)]
mod identity_picture_tests {
    use heartwood_common::identity_avatar::{rgb332_to_rgb565, rgb565_to_rgb332};

    #[test]
    fn the_stored_picture_format_is_the_framebuffer_cube() {
        // The signer stores an identity picture at one byte a pixel with
        // common's conversion, and the colour panels' framebuffer quantises
        // with pixel8's. One implementation in effect: equal on every value.
        for byte in 0..=255u8 {
            assert_eq!(rgb332_to_rgb565(byte), crate::pixel8::cube_to_raw(byte), "{byte:#04x}");
        }
        for raw in 0..=u16::MAX {
            assert_eq!(rgb565_to_rgb332(raw), crate::pixel8::raw_to_cube(raw), "{raw:#06x}");
        }
    }
}
