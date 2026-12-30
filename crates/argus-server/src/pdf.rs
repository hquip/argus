//! PDF export of the report blocks: headless Chromium prints them when one is
//! installed, otherwise a small writer lays them out itself. The writer uses the
//! Adobe-GB1 font PDF readers supply, so Chinese needs no font file.

use crate::doc::{dimensions, Block};
use crate::export::Shot;
use crate::report::esc;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PAGE: (f32, f32) = (595.0, 842.0);
const MARGIN: f32 = 48.0;
const TEXT_WIDTH: f32 = PAGE.0 - 2.0 * MARGIN;
const TIMEOUT: Duration = Duration::from_secs(90);
const MAX_PIXELS: u64 = 40_000_000;

/// `ARGUS_CHROMIUM`, or the first Chromium on `PATH`; `none` turns it off.
fn browser() -> Option<PathBuf> {
    if let Some(set) = std::env::var_os("ARGUS_CHROMIUM") {
        return (set != "none" && !set.is_empty()).then(|| set.into());
    }
    let path = std::env::var_os("PATH")?;
    [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "msedge",
    ]
    .iter()
    .flat_map(|name| std::env::split_paths(&path).map(move |dir| dir.join(name)))
    .find(|p| p.is_file())
}

const STYLE: &str = "@page{size:A4;margin:16mm 14mm}\
body{font:10.5pt/1.55 sans-serif;color:#1b1f24;margin:0}\
h1{font-size:16pt;margin:18px 0 8px}h2{font-size:13pt;margin:14px 0 6px}h3{font-size:11pt;margin:12px 0 4px}\
h1,h2,h3{break-after:avoid}h1.title{font-size:24pt;text-align:center;margin:120px 0 36px}\
p{margin:3px 0;overflow-wrap:anywhere}\
pre{font:8.5pt/1.45 monospace;background:#f4f5f7;padding:6px 8px;white-space:pre-wrap;overflow-wrap:anywhere}\
table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:9pt;margin:6px 0}\
th,td{border:1px solid #c9ced6;padding:3px 5px;text-align:left;vertical-align:top;overflow-wrap:anywhere}\
th{background:#eceff3}tr{break-inside:avoid}\
img{display:block;max-width:100%;max-height:220mm;margin:6px 0;break-inside:avoid}\
.break{break-after:page}";

/// The blocks as a self-contained page for the browser to print.
fn page(blocks: &[Block]) -> String {
    let mut out = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"Content-Security-Policy\" \
         content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\
         <title>Argus 审计报告</title><style>{STYLE}</style></head><body>"
    );
    for block in blocks {
        match block {
            Block::Title(t) => {
                let _ = write!(out, "<h1 class=\"title\">{}</h1>", esc(t));
            }
            Block::Heading(level, t) => {
                let level = (*level).clamp(1, 3);
                let _ = write!(out, "<h{level}>{}</h{level}>", esc(t));
            }
            Block::Text(t) => {
                let _ = write!(out, "<p>{}</p>", esc(t));
            }
            Block::Code(lines) => {
                let _ = write!(out, "<pre>{}</pre>", esc(&lines.join("\n")));
            }
            Block::Table(widths, rows) => {
                out.push_str("<table><colgroup>");
                let total: u32 = widths.iter().sum();
                for w in *widths {
                    let _ = write!(out, "<col style=\"width:{}%\">", w * 100 / total.max(1));
                }
                out.push_str("</colgroup>");
                for (i, row) in rows.iter().enumerate() {
                    let cell = if i == 0 { "th" } else { "td" };
                    out.push_str("<tr>");
                    for value in row {
                        let _ = write!(out, "<{cell}>{}</{cell}>", esc(value));
                    }
                    out.push_str("</tr>");
                }
                out.push_str("</table>");
            }
            Block::Image(shot) => {
                let _ = write!(
                    out,
                    "<img alt=\"{}\" src=\"data:{};base64,{}\">",
                    esc(&shot.name),
                    esc(&shot.mime),
                    STANDARD.encode(&shot.data)
                );
            }
            Block::PageBreak => out.push_str("<div class=\"break\"></div>"),
        }
    }
    out.push_str("</body></html>");
    out
}

/// Prints the blocks with the installed browser, which gets no network.
pub fn print(blocks: &[Block]) -> Option<Vec<u8>> {
    let browser = browser()?;
    let dir = std::env::temp_dir().join(format!("argus-pdf-{}", crate::auth::random_hex(12)));
    let out = run(&browser, &page(blocks), &dir);
    let _ = std::fs::remove_dir_all(&dir);
    match out {
        Ok(data) => Some(data),
        Err(e) => {
            eprintln!(
                "warning: {} 打印 PDF 失败，改用内置生成器：{e}",
                browser.display()
            );
            None
        }
    }
}

fn run(browser: &PathBuf, html: &str, dir: &std::path::Path) -> io::Result<Vec<u8>> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    let page = dir.join("report.html");
    let pdf = dir.join("report.pdf");
    std::fs::write(&page, html)?;
    let mut child = Command::new(browser)
        .args([
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--disable-background-networking",
            "--disable-component-update",
            "--host-resolver-rules=MAP * ~NOTFOUND",
            "--no-pdf-header-footer",
        ])
        .arg(format!("--user-data-dir={}", dir.join("profile").display()))
        .arg(format!("--print-to-pdf={}", pdf.display()))
        .arg(format!("file://{}", page.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let started = Instant::now();
    // some builds write the file and then linger
    let mut size = 0;
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        let now = std::fs::metadata(&pdf).map(|m| m.len()).unwrap_or_default();
        if now > 0 && now == size {
            break;
        }
        size = now;
        if started.elapsed() > TIMEOUT {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = child.kill();
    let _ = child.wait();
    let data = std::fs::read(&pdf)?;
    if !data.starts_with(b"%PDF-") {
        return Err(io::Error::other("输出不是 PDF"));
    }
    Ok(data)
}

/// An image in the form a PDF stream takes.
struct Image {
    size: (u32, u32),
    dict: String,
    data: Vec<u8>,
}

fn deflate(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = ZlibEncoder::new(Vec::new(), Compression::default());
    out.write_all(data).ok()?;
    out.finish().ok()
}

/// JPEG and 8-bit non-interlaced PNG; other images are only named in the text.
fn image(shot: &Shot) -> Option<Image> {
    let size = dimensions(&shot.data)?;
    if size.0 == 0 || size.1 == 0 || size.0 as u64 * size.1 as u64 > MAX_PIXELS {
        return None;
    }
    let data = &shot.data;
    if shot.mime == "image/jpeg" {
        return Some(Image {
            size,
            dict: "/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode".into(),
            data: data.clone(),
        });
    }
    if shot.mime != "image/png" || data.get(24) != Some(&8) || data.get(28) != Some(&0) {
        return None;
    }
    let (colors, alpha) = match data.get(25)? {
        0 => (1, 0),
        2 => (3, 0),
        4 => (1, 1),
        6 => (3, 1),
        _ => return None,
    };
    let mut packed = Vec::new();
    let mut at = 8;
    while at + 8 <= data.len() {
        let length = u32::from_be_bytes(data[at..at + 4].try_into().ok()?) as usize;
        if &data[at + 4..at + 8] == b"IDAT" {
            packed.extend_from_slice(data.get(at + 8..at + 8 + length)?);
        }
        at += length + 12;
    }
    let space = if colors == 1 { "Gray" } else { "RGB" };
    let mut dict = format!("/ColorSpace /Device{space} /BitsPerComponent 8 /Filter /FlateDecode");
    if alpha == 0 {
        let _ = write!(
            dict,
            " /DecodeParms << /Predictor 15 /Colors {colors} /BitsPerComponent 8 /Columns {} >>",
            size.0
        );
        return Some(Image {
            size,
            dict,
            data: packed,
        });
    }
    // drop the alpha channel: undo the row filters, then keep the colour bytes
    let step = colors + alpha;
    let width = size.0 as usize * step;
    let mut raw = Vec::new();
    ZlibDecoder::new(packed.as_slice())
        .take((width as u64 + 1) * size.1 as u64)
        .read_to_end(&mut raw)
        .ok()?;
    let mut above = vec![0u8; width];
    let mut out = Vec::with_capacity(size.0 as usize * size.1 as usize * colors);
    for row in raw.chunks_exact(width + 1) {
        let mut line = row[1..].to_vec();
        for i in 0..width {
            let a = if i >= step { line[i - step] } else { 0 };
            let b = above[i];
            let c = if i >= step { above[i - step] } else { 0 };
            let add = match row[0] {
                1 => a,
                2 => b,
                3 => ((a as u16 + b as u16) / 2) as u8,
                4 => {
                    let p = a as i16 + b as i16 - c as i16;
                    let (pa, pb, pc) = (
                        (p - a as i16).abs(),
                        (p - b as i16).abs(),
                        (p - c as i16).abs(),
                    );
                    if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    }
                }
                _ => 0,
            };
            line[i] = line[i].wrapping_add(add);
        }
        for pixel in line.chunks_exact(step) {
            // composited onto white
            let a = pixel[colors] as u16;
            out.extend(
                pixel[..colors]
                    .iter()
                    .map(|&v| ((v as u16 * a + 255 * (255 - a)) / 255) as u8),
            );
        }
        above = line;
    }
    Some(Image {
        size,
        dict,
        data: deflate(&out)?,
    })
}

/// Advance in ems: ASCII is half width in this font, everything else full.
fn advance(c: char) -> f32 {
    if c.is_ascii() {
        0.5
    } else {
        1.0
    }
}

fn wrap(text: &str, size: f32, width: f32) -> Vec<String> {
    let max = (width / size).max(1.0);
    let mut lines = Vec::new();
    for part in text.split('\n') {
        let mut line = String::new();
        let mut used = 0.0;
        for c in part.chars().filter(|&c| c == '\t' || !c.is_control()) {
            let (c, times) = if c == '\t' { (' ', 4) } else { (c, 1) };
            for _ in 0..times {
                if used + advance(c) > max {
                    lines.push(std::mem::take(&mut line));
                    used = 0.0;
                }
                line.push(c);
                used += advance(c);
            }
        }
        lines.push(line);
    }
    lines
}

struct Layout {
    pages: Vec<String>,
    /// Distance left below the cursor.
    y: f32,
    images: Vec<(Image, usize)>,
}

impl Layout {
    fn break_page(&mut self) {
        self.pages.push(String::new());
        self.y = PAGE.1 - MARGIN;
    }

    fn need(&mut self, height: f32) {
        if self.y - height < MARGIN {
            self.break_page();
        }
    }

    fn page(&mut self) -> &mut String {
        self.pages.last_mut().expect("one page")
    }

    fn text(&mut self, x: f32, y: f32, size: f32, text: &str) {
        // characters outside the basic plane have no code in this encoding
        let hex: String = text
            .chars()
            .map(|c| format!("{:04X}", u16::try_from(c as u32).unwrap_or(0x3f)))
            .collect();
        let _ = writeln!(
            self.page(),
            "BT /F1 {size} Tf {x:.1} {y:.1} Td <{hex}> Tj ET"
        );
    }

    fn paragraph(&mut self, text: &str, size: f32) {
        for line in wrap(text, size, TEXT_WIDTH) {
            self.need(size * 1.5);
            self.y -= size * 1.5;
            self.text(MARGIN, self.y, size, &line);
        }
    }

    fn table(&mut self, widths: &[u32], rows: &[Vec<String>]) {
        const SIZE: f32 = 8.0;
        const LEADING: f32 = 11.0;
        let total: u32 = widths.iter().sum();
        let widths: Vec<f32> = widths
            .iter()
            .map(|&w| w as f32 * TEXT_WIDTH / total as f32)
            .collect();
        self.y -= 4.0;
        for (n, row) in rows.iter().enumerate() {
            let cells: Vec<Vec<String>> = row
                .iter()
                .zip(&widths)
                .map(|(c, &w)| wrap(c, SIZE, w - 6.0))
                .collect();
            let lines = cells.iter().map(Vec::len).max().unwrap_or(1);
            let mut first = 0;
            // a row taller than a page continues on the next
            while first < lines {
                self.need(LEADING + 4.0);
                let room = ((self.y - MARGIN - 4.0) / LEADING) as usize;
                let take = room.clamp(1, lines - first);
                let height = take as f32 * LEADING + 4.0;
                let bottom = self.y - height;
                let mut x = MARGIN;
                for (cell, &w) in cells.iter().zip(&widths) {
                    let fill = if n == 0 { "0.95 g" } else { "1 g" };
                    let _ = writeln!(
                        self.page(),
                        "q {fill} 0.75 G 0.5 w {x:.1} {bottom:.1} {w:.1} {height:.1} re B Q"
                    );
                    for (i, line) in cell.iter().skip(first).take(take).enumerate() {
                        let y = self.y - (i as f32 + 1.0) * LEADING;
                        self.text(x + 3.0, y, SIZE, line);
                    }
                    x += w;
                }
                self.y = bottom;
                first += take;
            }
        }
        self.y -= 6.0;
    }

    fn picture(&mut self, image: Image) {
        let (w, h) = (image.size.0 as f32, image.size.1 as f32);
        let scale = (TEXT_WIDTH / w).min(420.0 / h).min(0.75);
        let (w, h) = (w * scale, h * scale);
        self.need(h + 8.0);
        self.y -= h + 4.0;
        let (n, y, page) = (self.images.len(), self.y, self.pages.len() - 1);
        let _ = writeln!(
            self.page(),
            "q {w:.1} 0 0 {h:.1} {MARGIN} {y:.1} cm /Im{n} Do Q"
        );
        self.images.push((image, page));
    }
}

pub fn write(blocks: &[Block]) -> Vec<u8> {
    let mut layout = Layout {
        pages: Vec::new(),
        y: 0.0,
        images: Vec::new(),
    };
    layout.break_page();
    for block in blocks {
        match block {
            Block::Title(text) => {
                layout.y -= 120.0;
                layout.paragraph(text, 26.0);
                layout.y -= 30.0;
            }
            Block::Heading(level, text) => {
                let size = [15.0, 12.0, 10.0][(*level as usize).clamp(1, 3) - 1];
                // keep a heading with what follows it
                layout.need(size * 6.0);
                layout.y -= size * 0.6;
                layout.paragraph(text, size);
                layout.y -= 3.0;
            }
            Block::Text(text) => layout.paragraph(text, 9.5),
            Block::Code(lines) => lines.iter().for_each(|l| layout.paragraph(l, 8.0)),
            Block::Table(widths, rows) => layout.table(widths, rows),
            Block::PageBreak => layout.break_page(),
            Block::Image(shot) => match image(shot) {
                Some(image) => layout.picture(image),
                None => layout.paragraph(&format!("[图片 {} 无法嵌入 PDF]", shot.name), 9.0),
            },
        }
    }
    assemble(layout)
}

fn assemble(layout: Layout) -> Vec<u8> {
    let count = layout.pages.len();
    // 1 catalog, 2 page tree, 3-5 font, then images, then a page and its content each
    let first_page = 6 + layout.images.len();
    let kids: Vec<String> = (0..count)
        .map(|i| format!("{} 0 R", first_page + 2 * i))
        .collect();
    let mut objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {count} >>",
            kids.join(" ")
        )
        .into_bytes(),
        b"<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light /Encoding /UniGB-UCS2-H /DescendantFonts [4 0 R] >>".to_vec(),
        b"<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light /CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 2 >> /FontDescriptor 5 0 R /DW 1000 /W [1 95 500] >>".to_vec(),
        b"<< /Type /FontDescriptor /FontName /STSong-Light /Flags 6 /FontBBox [-25 -254 1000 880] /ItalicAngle 0 /Ascent 880 /Descent -120 /CapHeight 880 /StemV 93 >>".to_vec(),
    ];
    let stream = |dict: &str, data: &[u8]| {
        let mut out = format!("<< {dict} /Length {} >>\nstream\n", data.len()).into_bytes();
        out.extend_from_slice(data);
        out.extend_from_slice(b"\nendstream");
        out
    };
    for (image, _) in &layout.images {
        let dict = format!(
            "/Type /XObject /Subtype /Image /Width {} /Height {} {}",
            image.size.0, image.size.1, image.dict
        );
        objects.push(stream(&dict, &image.data));
    }
    for (i, content) in layout.pages.iter().enumerate() {
        let images: String = layout
            .images
            .iter()
            .enumerate()
            .filter(|(_, (_, page))| *page == i)
            .map(|(n, _)| format!("/Im{n} {} 0 R ", 6 + n))
            .collect();
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] /Resources << /Font << /F1 3 0 R >> /XObject << {images}>> >> /Contents {} 0 R >>",
                PAGE.0,
                PAGE.1,
                first_page + 2 * i + 1
            )
            .into_bytes(),
        );
        objects.push(stream("", content.as_bytes()));
    }
    let mut out = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, object) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(object);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    let mut tail = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for offset in offsets {
        let _ = writeln!(tail, "{offset:010} 00000 n ");
    }
    let _ = write!(
        tail,
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    );
    out.extend_from_slice(tail.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printed_page_escapes_audited_code() {
        let html = page(&[
            Block::Code(vec!["<script>alert(1)</script>".into()]),
            Block::Table(&[1, 1], vec![vec!["a".into(), "<b>".into()]]),
        ]);
        assert!(html.contains("&lt;script&gt;") && html.contains("<th>&lt;b&gt;</th>"));
        assert!(!html.contains("<script>") && html.contains("default-src 'none'"));
    }
}
