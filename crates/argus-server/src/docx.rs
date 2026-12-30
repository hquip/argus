//! A minimal OOXML writer for the report blocks.

use crate::doc::{dimensions, Block};
use std::fmt::Write as _;
use std::io::{self, Cursor, Write};
use zip::write::SimpleFileOptions;

/// Text width of an A4 page with 2 cm margins, in twentieths of a point.
const WIDTH: u32 = 9638;
const EMU_PER_PIXEL: u64 = 9525;
const MAX_CX: u64 = WIDTH as u64 * 635;
const MAX_CY: u64 = 7_500_000;

const NS: &str = "xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" \
 xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" \
 xmlns:wp=\"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing\" \
 xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" \
 xmlns:pic=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"";
const HEAD: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>";

/// Escapes text and drops what XML 1.0 cannot carry.
fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("    "),
            '\n' => out.push(' '),
            c if c < ' ' || matches!(c, '\u{fffe}' | '\u{ffff}') => {}
            c => out.push(c),
        }
    }
    out
}

fn paragraph(out: &mut String, style: &str, text: &str) {
    out.push_str("<w:p>");
    if !style.is_empty() {
        let _ = write!(out, "<w:pPr><w:pStyle w:val=\"{style}\"/></w:pPr>");
    }
    let _ = write!(
        out,
        "<w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
        esc(text)
    );
}

fn table(out: &mut String, widths: &[u32], rows: &[Vec<String>]) {
    let total: u32 = widths.iter().sum();
    let widths: Vec<u32> = widths.iter().map(|w| w * WIDTH / total).collect();
    out.push_str("<w:tbl><w:tblPr><w:tblStyle w:val=\"Grid\"/><w:tblW w:w=\"5000\" w:type=\"pct\"/></w:tblPr><w:tblGrid>");
    for w in &widths {
        let _ = write!(out, "<w:gridCol w:w=\"{w}\"/>");
    }
    out.push_str("</w:tblGrid>");
    for (n, row) in rows.iter().enumerate() {
        out.push_str("<w:tr>");
        out.push_str(if n == 0 {
            "<w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>"
        } else {
            "<w:trPr><w:cantSplit/></w:trPr>"
        });
        for (cell, w) in row.iter().zip(&widths) {
            let _ = write!(out, "<w:tc><w:tcPr><w:tcW w:w=\"{w}\" w:type=\"dxa\"/>");
            if n == 0 {
                out.push_str("<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"F3F4F6\"/>");
            }
            out.push_str("</w:tcPr>");
            paragraph(out, if n == 0 { "CellHead" } else { "Cell" }, cell);
            out.push_str("</w:tc>");
        }
        out.push_str("</w:tr>");
    }
    out.push_str("</w:tbl><w:p/>");
}

fn drawing(out: &mut String, n: usize, name: &str, pixels: (u32, u32)) {
    let (mut cx, mut cy) = (
        pixels.0.max(1) as u64 * EMU_PER_PIXEL,
        pixels.1.max(1) as u64 * EMU_PER_PIXEL,
    );
    if cx > MAX_CX {
        (cx, cy) = (MAX_CX, cy * MAX_CX / cx);
    }
    if cy > MAX_CY {
        (cx, cy) = (cx * MAX_CY / cy, MAX_CY);
    }
    let name = esc(name);
    let _ = write!(
        out,
        "<w:p><w:r><w:drawing><wp:inline distT=\"0\" distB=\"0\" distL=\"0\" distR=\"0\">\
         <wp:extent cx=\"{cx}\" cy=\"{cy}\"/><wp:docPr id=\"{n}\" name=\"{name}\"/>\
         <a:graphic><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/picture\">\
         <pic:pic><pic:nvPicPr><pic:cNvPr id=\"{n}\" name=\"{name}\"/><pic:cNvPicPr/></pic:nvPicPr>\
         <pic:blipFill><a:blip r:embed=\"img{n}\"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>\
         <pic:spPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"{cx}\" cy=\"{cy}\"/></a:xfrm>\
         <a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom></pic:spPr></pic:pic>\
         </a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"
    );
}

fn styles() -> String {
    let mut out = format!(
        "{HEAD}<w:styles {NS}><w:docDefaults><w:rPrDefault><w:rPr>\
         <w:rFonts w:ascii=\"Calibri\" w:hAnsi=\"Calibri\" w:eastAsia=\"Microsoft YaHei\"/>\
         <w:sz w:val=\"21\"/><w:lang w:val=\"en-US\" w:eastAsia=\"zh-CN\"/></w:rPr></w:rPrDefault>\
         <w:pPrDefault><w:pPr><w:spacing w:after=\"80\"/></w:pPr></w:pPrDefault></w:docDefaults>"
    );
    // (id, name, half-points, bold, outline level)
    for (id, name, size, bold, level) in [
        ("Title", "Title", 44, true, None),
        ("Heading1", "heading 1", 30, true, Some(0)),
        ("Heading2", "heading 2", 25, true, Some(1)),
        ("Heading3", "heading 3", 22, true, Some(2)),
        ("Cell", "Cell", 18, false, None),
        ("CellHead", "Cell Head", 18, true, None),
    ] {
        let _ = write!(
            out,
            "<w:style w:type=\"paragraph\" w:styleId=\"{id}\"><w:name w:val=\"{name}\"/><w:qFormat/><w:pPr>"
        );
        if let Some(level) = level {
            let _ = write!(
                out,
                "<w:keepNext/><w:spacing w:before=\"200\" w:after=\"120\"/><w:outlineLvl w:val=\"{level}\"/>"
            );
        }
        out.push_str("</w:pPr><w:rPr>");
        if bold {
            out.push_str("<w:b/>");
        }
        let _ = write!(out, "<w:sz w:val=\"{size}\"/></w:rPr></w:style>");
    }
    out.push_str(
        "<w:style w:type=\"paragraph\" w:styleId=\"Code\"><w:name w:val=\"Code\"/><w:pPr>\
         <w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"F6F8FA\"/><w:spacing w:after=\"0\"/></w:pPr>\
         <w:rPr><w:rFonts w:ascii=\"Consolas\" w:hAnsi=\"Consolas\"/><w:sz w:val=\"17\"/></w:rPr></w:style>\
         <w:style w:type=\"table\" w:styleId=\"Grid\"><w:name w:val=\"Table Grid\"/><w:tblPr><w:tblBorders>",
    );
    for side in ["top", "left", "bottom", "right", "insideH", "insideV"] {
        let _ = write!(
            out,
            "<w:{side} w:val=\"single\" w:sz=\"4\" w:color=\"D1D5DB\"/>"
        );
    }
    out.push_str("</w:tblBorders></w:tblPr></w:style></w:styles>");
    out
}

pub fn write(blocks: &[Block]) -> io::Result<Vec<u8>> {
    let mut body = format!("{HEAD}<w:document {NS}><w:body>");
    let mut rels = format!(
        "{HEAD}<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         <Relationship Id=\"styles\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>"
    );
    let mut media = Vec::new();
    for block in blocks {
        match block {
            Block::Title(text) => paragraph(&mut body, "Title", text),
            Block::Heading(level, text) => paragraph(&mut body, &format!("Heading{level}"), text),
            Block::Text(text) => text.lines().for_each(|l| paragraph(&mut body, "", l)),
            Block::Code(lines) => {
                lines.iter().for_each(|l| paragraph(&mut body, "Code", l));
                body.push_str("<w:p/>");
            }
            Block::Table(widths, rows) => table(&mut body, widths, rows),
            Block::PageBreak => body.push_str("<w:p><w:r><w:br w:type=\"page\"/></w:r></w:p>"),
            Block::Image(shot) => {
                let n = media.len() + 1;
                let ext = shot.mime.rsplit('/').next().unwrap_or("png");
                let _ = write!(
                    rels,
                    "<Relationship Id=\"img{n}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/image\" Target=\"media/image{n}.{ext}\"/>"
                );
                let pixels = dimensions(&shot.data).unwrap_or((640, 480));
                drawing(&mut body, n, &shot.name, pixels);
                media.push((format!("word/media/image{n}.{ext}"), shot.data.clone()));
            }
        }
    }
    body.push_str(
        "<w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/><w:pgMar w:top=\"1134\" w:right=\"1134\" \
         w:bottom=\"1134\" w:left=\"1134\" w:header=\"567\" w:footer=\"567\" w:gutter=\"0\"/></w:sectPr></w:body></w:document>",
    );
    rels.push_str("</Relationships>");

    let mut types = format!(
        "{HEAD}<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>"
    );
    for ext in ["png", "jpeg", "gif", "webp"] {
        let _ = write!(
            types,
            "<Default Extension=\"{ext}\" ContentType=\"image/{ext}\"/>"
        );
    }
    for (part, kind) in [("document", "document.main"), ("styles", "styles")] {
        let _ = write!(
            types,
            "<Override PartName=\"/word/{part}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.{kind}+xml\"/>"
        );
    }
    types.push_str("</Types>");
    let root = format!(
        "{HEAD}<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         <Relationship Id=\"doc\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>"
    );

    let styles = styles();
    let mut parts: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", types.as_bytes()),
        ("_rels/.rels", root.as_bytes()),
        ("word/document.xml", body.as_bytes()),
        ("word/styles.xml", styles.as_bytes()),
        ("word/_rels/document.xml.rels", rels.as_bytes()),
    ];
    parts.extend(media.iter().map(|(n, d)| (n.as_str(), d.as_slice())));
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in parts {
        zip.start_file(name, SimpleFileOptions::default())?;
        zip.write_all(data)?;
    }
    Ok(zip.finish()?.into_inner())
}
