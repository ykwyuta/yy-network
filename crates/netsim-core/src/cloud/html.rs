//! Just enough HTML to show a page as text and fill in its forms.

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Page {
    pub title: String,
    pub text: String,
    pub forms: Vec<Form>,
    pub links: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Form {
    pub action: String,
    pub post: bool,
    /// The page sends it by itself.
    pub auto: bool,
    pub button: String,
    pub fields: Vec<Field>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Field {
    pub name: String,
    pub kind: String,
    pub value: String,
    pub label: String,
}

fn decode(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out += &rest[..i];
        rest = &rest[i..];
        let end = rest.find(';').filter(|e| *e < 12);
        let c = end.and_then(|e| match &rest[1..e] {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            x => x.strip_prefix('#').and_then(|n| n.strip_prefix(['x', 'X']).map_or(n.parse().ok(), |h| u32::from_str_radix(h, 16).ok())).and_then(char::from_u32),
        });
        match (c, end) {
            (Some(c), Some(e)) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out + rest
}

fn attributes(tag: &str) -> Vec<(String, String)> {
    let mut v = vec![];
    let mut s = tag.trim_start();
    while !s.is_empty() {
        let n = s.find(|c: char| c == '=' || c.is_whitespace()).unwrap_or(s.len());
        let name = s[..n].to_ascii_lowercase();
        s = s[n..].trim_start();
        let mut value = String::new();
        if let Some(r) = s.strip_prefix('=') {
            let r = r.trim_start();
            let (a, b) = match r.chars().next() {
                Some(q @ ('"' | '\'')) => r[1..].split_once(q).unwrap_or((&r[1..], "")),
                _ => r.split_at(r.find(char::is_whitespace).unwrap_or(r.len())),
            };
            (value, s) = (decode(a), b.trim_start());
        }
        if !name.trim_matches('/').is_empty() {
            v.push((name, value));
        }
    }
    v
}

pub fn parse(html: &str) -> Page {
    let mut p = Page::default();
    let (mut rest, mut auto) = (html, false);
    let (mut title, mut link, mut label, mut button, mut form): (bool, Option<(String, String)>, Option<String>, Option<String>, Option<Form>) = Default::default();
    let mut said = String::new();
    loop {
        let (text, after) = rest.split_once('<').unwrap_or((rest, ""));
        let t = decode(text);
        if title {
            p.title += &t;
        } else if let Some(b) = &mut button {
            *b += &t;
        } else {
            if let Some(l) = &mut link {
                l.1 += &t;
            }
            match &mut label {
                Some(l) => *l += &t,
                None => {
                    // runs of white space count as one
                    for c in t.chars() {
                        match c.is_whitespace() {
                            true if p.text.ends_with([' ', '\n']) || p.text.is_empty() => {}
                            true => p.text.push(' '),
                            false => p.text.push(c),
                        }
                    }
                }
            }
        }
        if after.is_empty() {
            break;
        }
        if let Some(r) = after.strip_prefix("!--") {
            rest = r.split_once("-->").map_or("", |x| x.1);
            continue;
        }
        let (tag, more) = after.split_once('>').unwrap_or((after, ""));
        rest = more;
        let n = tag.find(|c: char| c.is_whitespace()).unwrap_or(tag.len());
        let (name, attrs) = (tag[..n].trim_end_matches('/').to_ascii_lowercase(), attributes(&tag[n..]));
        let get = |k: &str| attrs.iter().find(|a| a.0 == k).map_or(String::new(), |a| a.1.clone());
        match name.as_str() {
            "script" | "style" => rest = rest.find(&format!("</{name}")).map_or("", |i| &rest[i..]),
            "title" | "/title" => title = name == "title",
            "body" => auto = get("onload").contains("submit()"),
            "a" => link = Some((get("href"), String::new())),
            "/a" => {
                if let Some((h, t)) = link.take().filter(|l| !l.0.is_empty()) {
                    p.text += &format!(" [{}]", p.links.len() + 1);
                    p.links.push((t.trim().to_string(), h));
                }
            }
            "label" => label = Some(String::new()),
            "/label" => said = label.take().unwrap_or_default().trim().to_string(),
            "form" => form = Some(Form { action: get("action"), post: get("method").eq_ignore_ascii_case("post"), auto, ..Default::default() }),
            "/form" => p.forms.extend(form.take()),
            "input" if !get("name").is_empty() => {
                if let Some(f) = &mut form {
                    let kind = get("type").to_ascii_lowercase();
                    f.fields.push(Field { name: get("name"), kind: if kind.is_empty() { "text".into() } else { kind }, value: get("value"), label: std::mem::take(&mut said) });
                }
            }
            "button" => button = Some(String::new()),
            "/button" => {
                if let (Some(f), Some(b)) = (&mut form, button.take()) {
                    f.button = b.trim().into();
                }
            }
            "li" => p.text += "\n・",
            "td" => p.text += "  ",
            "br" | "p" | "div" | "tr" | "h1" | "h2" | "h3" | "/p" | "/h1" | "/h2" | "/h3" | "/tr" | "ul" | "/ul" => p.text.push('\n'),
            _ => {}
        }
    }
    p.forms.extend(form);
    let mut lines: Vec<&str> = p.text.lines().map(str::trim).collect();
    lines.dedup_by(|a, b| a.is_empty() && b.is_empty());
    p.text = lines.join("\n").trim().to_string();
    p.title = p.title.trim().into();
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_pages() {
        let p = parse("<html><head><title>A &amp; B</title><style>x{}</style></head><body onload=\"document.forms[0].submit()\"><h1>見出し</h1><p>1 &lt; 2 <a href='/x?a=1&amp;b=2'>次</a></p>\
<form method=\"POST\" action=\"/go\"><label>名前</label><input name=u><input type=hidden name=\"h\" value=\"&quot;v&quot;\"><button>送る</button></form><ul><li>一<li>二</ul>&unknown; end");
        assert_eq!((p.title.as_str(), p.links.as_slice()), ("A & B", &[("次".to_string(), "/x?a=1&b=2".to_string())][..]));
        let f = &p.forms[0];
        assert!(f.post && f.auto && f.action == "/go" && f.button == "送る");
        assert_eq!(f.fields[0].label, "名前");
        assert_eq!(f.fields[1].value, "\"v\"");
        assert!(p.text.contains("1 < 2 次 [1]") && p.text.contains("・一\n・二") && p.text.ends_with("&unknown; end"), "{}", p.text);
        for broken in ["<", "<a", "<form><input name=x", "&", "<p <b>", "</", "<!-- x"] {
            parse(broken);
        }
    }
}
