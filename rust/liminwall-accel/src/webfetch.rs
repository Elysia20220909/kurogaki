//! AVX2/SSE2 inline JS endpoint scanner + zero-copy single-pass streaming HTML -> Markdown/Recon kernel
//! for `internal/ai/webfetch`.

use std::borrow::Cow;
use std::collections::HashSet;

const REL_PATH_OK: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        let c = i as u8;
        t[i] = matches!(
            c,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'.'
                | b'_'
                | b'~'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'%'
                | b'/'
                | b'?'
                | b'#'
                | b'['
                | b']'
                | b'-'
        );
        i += 1;
    }
    t
};

#[inline(always)]
fn is_quote(c: u8) -> bool {
    c == b'"' || c == b'\'' || c == b'`'
}

#[inline(always)]
fn is_re_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

/// Scans `src` for matches identical to Go's `reEndpoint`:
/// `["'` + "`" + `](https?://[^"'` + "`" + `\s]+|/[A-Za-z0-9._~$&'()*+,;=:@%/?#\[\]-]{2,})["'` + "`" + `]`
pub fn scan_endpoints(src: &[u8], max_matches: usize, out: &mut Vec<(u32, u32)>) {
    out.clear();
    if max_matches == 0 || src.len() < 4 {
        return;
    }
    let mut i = 0usize;
    let n = src.len();
    while i + 3 < n && out.len() < max_matches {
        let qpos = find_next_quote(src, i);
        if qpos + 3 >= n {
            break;
        }
        let p = qpos + 1;
        if src[p] == b'h' && p + 7 < n && src[p..].starts_with(b"http") {
            let mut k = p + 4;
            if k < n && src[k] == b's' {
                k += 1;
            }
            if k + 3 < n && &src[k..k + 3] == b"://" {
                k += 3;
                let body_start = k;
                while k < n && !is_quote(src[k]) && !is_re_space(src[k]) {
                    k += 1;
                }
                if k > body_start && k < n && is_quote(src[k]) {
                    out.push((p as u32, (k - p) as u32));
                    i = k + 1;
                    continue;
                }
            }
        }
        if src[p] == b'/' {
            let mut k = p + 1;
            while k < n && REL_PATH_OK[src[k] as usize] {
                k += 1;
            }
            if k < n && is_quote(src[k]) && k - (p + 1) >= 2 {
                out.push((p as u32, (k - p) as u32));
                i = k + 1;
                continue;
            }
            let mut bk = k;
            let mut matched = false;
            while bk > p + 3 {
                bk -= 1;
                if src[bk] == b'\'' {
                    out.push((p as u32, (bk - p) as u32));
                    i = bk + 1;
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
        }
        i = qpos + 1;
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn find_next_quote_avx2(src: &[u8], start: usize) -> usize {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let v_dq = _mm256_set1_epi8(b'"' as i8);
    let v_sq = _mm256_set1_epi8(b'\'' as i8);
    let v_bt = _mm256_set1_epi8(b'`' as i8);

    let ptr = src.as_ptr();
    let n = src.len();
    let mut i = start;
    while i + 32 <= n {
        let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
        let hit = _mm256_or_si256(
            _mm256_cmpeq_epi8(v, v_dq),
            _mm256_or_si256(_mm256_cmpeq_epi8(v, v_sq), _mm256_cmpeq_epi8(v, v_bt)),
        );
        let mask = _mm256_movemask_epi8(hit) as u32;
        if mask != 0 {
            return i + mask.trailing_zeros() as usize;
        }
        i += 32;
    }
    while i < n {
        if is_quote(src[i]) {
            return i;
        }
        i += 1;
    }
    n
}

#[inline(always)]
fn find_next_quote(src: &[u8], start: usize) -> usize {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if src.len().saturating_sub(start) >= 32 && std::is_x86_feature_detected!("avx2") {
            return unsafe { find_next_quote_avx2(src, start) };
        }
    }
    let mut i = start;
    while i < src.len() {
        if is_quote(src[i]) {
            return i;
        }
        i += 1;
    }
    src.len()
}

/// Zero-DOM, zero-copy-slice single-pass streaming HTML -> Markdown + Recon extractor.
pub fn parse_html_streaming<'a>(src: &'a [u8], extract_recon: bool) -> (Vec<u8>, Vec<u8>) {
    let mut md_raw = Vec::with_capacity(src.len() / 2 + 256);

    // Flat byte arenas + borrowed dedup sets (eliminates tens of thousands of per-tag String allocs!)
    let mut comments_buf: Vec<u8> = Vec::new();
    let mut scripts_buf: Vec<u8> = Vec::new();
    let mut endpoints_buf: Vec<u8> = Vec::new();
    let mut forms_buf: Vec<u8> = Vec::new();
    let mut metas_buf: Vec<u8> = Vec::new();
    let mut links_buf: Vec<u8> = Vec::new();

    let mut seen_script: HashSet<Cow<'a, [u8]>> = HashSet::new();
    let mut seen_endpoint: HashSet<&'a [u8]> = HashSet::new();
    let mut seen_link: HashSet<Cow<'a, [u8]>> = HashSet::new();
    let mut unique_link_count: usize = 0;

    let mut skip_depth: usize = 0;
    let mut in_pre: bool = false;
    let mut pre_buf: Vec<u8> = Vec::new();
    let mut in_anchor: bool = false;
    let mut anchor_href: Cow<'a, [u8]> = Cow::Borrowed(&[]);
    let mut anchor_buf: Vec<u8> = Vec::new();
    let mut in_form: bool = false;
    let mut form_first_input: bool = true;
    let mut ep_scratch: Vec<(u32, u32)> = Vec::with_capacity(40);

    let n = src.len();
    let mut i = 0usize;

    while i < n {
        let lt = find_byte_fast(src, i, b'<');
        if lt > i {
            let txt = &src[i..lt];
            if skip_depth == 0 {
                if in_pre {
                    decode_entities_into(txt, &mut pre_buf, false);
                } else if in_anchor {
                    decode_entities_into(txt, &mut anchor_buf, true);
                } else {
                    decode_entities_into(txt, &mut md_raw, true);
                }
            }
        }
        if lt >= n {
            break;
        }
        i = lt;

        if i + 4 <= n && &src[i..i + 4] == b"<!--" {
            let start = i + 4;
            let end = find_subslice(src, start, b"-->").unwrap_or(n);
            if extract_recon {
                let mark = comments_buf.len();
                comments_buf.extend_from_slice(b"- ");
                append_one_line(&mut comments_buf, &src[start..end], 300);
                if comments_buf.len() > mark + 2 {
                    comments_buf.push(b'\n');
                } else {
                    comments_buf.truncate(mark);
                }
            }
            i = if end + 3 <= n { end + 3 } else { n };
            continue;
        }
        if i + 2 <= n && (src[i + 1] == b'!' || src[i + 1] == b'?') {
            let gt = find_byte_fast(src, i + 2, b'>');
            i = (gt + 1).min(n);
            continue;
        }

        let is_close = i + 1 < n && src[i + 1] == b'/';
        let name_start = if is_close { i + 2 } else { i + 1 };
        let mut p = name_start;
        while p < n && !src[p].is_ascii_whitespace() && src[p] != b'>' && src[p] != b'/' {
            p += 1;
        }
        if p == name_start {
            if skip_depth == 0 {
                let target = if in_pre {
                    &mut pre_buf
                } else if in_anchor {
                    &mut anchor_buf
                } else {
                    &mut md_raw
                };
                target.push(b'<');
            }
            i += 1;
            continue;
        }
        let mut tag_buf = [0u8; 16];
        let tlen = (p - name_start).min(16);
        for k in 0..tlen {
            tag_buf[k] = src[name_start + k].to_ascii_lowercase();
        }
        let tag = &tag_buf[..tlen];

        let gt = find_tag_end(src, p);
        let attr_slice = &src[p..gt];
        let self_close = gt > p && src[gt - 1] == b'/';
        i = (gt + 1).min(n);

        // Raw-text elements (<script>, <style>)
        if !is_close && (tag == b"script" || tag == b"style") {
            let close_pat: &[u8] = if tag == b"script" { b"</script" } else { b"</style" };
            let body_start = i;
            let close_pos = find_ascii_ci(src, body_start, close_pat).unwrap_or(n);
            let close_gt = if close_pos < n {
                find_byte_fast(src, close_pos + close_pat.len(), b'>')
            } else {
                n
            };

            if extract_recon && tag == b"script" {
                if let Some(s) = get_attr_cow(attr_slice, b"src") {
                    if !s.is_empty() && !seen_script.contains(&s) {
                        scripts_buf.extend_from_slice(b"- ");
                        scripts_buf.extend_from_slice(&s);
                        scripts_buf.push(b'\n');
                        seen_script.insert(s);
                    }
                } else {
                    let body = &src[body_start..close_pos];
                    if find_byte_fast(body, 0, b'/') < body.len() {
                        scan_endpoints(body, 40, &mut ep_scratch);
                        for &(st, ln) in &ep_scratch {
                            let ep = &body[st as usize..(st + ln) as usize];
                            if seen_endpoint.insert(ep) {
                                endpoints_buf.extend_from_slice(b"- ");
                                endpoints_buf.extend_from_slice(ep);
                                endpoints_buf.push(b'\n');
                            }
                        }
                    }
                }
            }
            i = (close_gt + 1).min(n);
            continue;
        }

        if matches!(tag, b"noscript" | b"svg" | b"template") {
            if is_close {
                skip_depth = skip_depth.saturating_sub(1);
            } else if !self_close {
                skip_depth += 1;
            }
            continue;
        }

        if extract_recon {
            if !is_close {
                match tag {
                    b"form" => {
                        in_form = true;
                        form_first_input = true;
                        forms_buf.extend_from_slice(b"- ");
                        match get_attr_cow(attr_slice, b"method") {
                            Some(m) if !m.is_empty() => {
                                for &c in m.as_ref() {
                                    forms_buf.push(c.to_ascii_uppercase());
                                }
                            }
                            _ => forms_buf.extend_from_slice(b"GET"),
                        }
                        forms_buf.push(b' ');
                        if let Some(act) = get_attr_cow(attr_slice, b"action") {
                            forms_buf.extend_from_slice(&act);
                        }
                        forms_buf.extend_from_slice(" → ".as_bytes());
                    }
                    b"input" | b"textarea" | b"select" if in_form => {
                        if !form_first_input {
                            forms_buf.push(b' ');
                        }
                        form_first_input = false;
                        let typ = get_attr_cow(attr_slice, b"type")
                            .filter(|s| !s.is_empty())
                            .unwrap_or(Cow::Borrowed(tag));
                        if let Some(name) = get_attr_cow(attr_slice, b"name") {
                            forms_buf.extend_from_slice(&name);
                        }
                        forms_buf.push(b'(');
                        forms_buf.extend_from_slice(&typ);
                        if typ.as_ref() == b"hidden" {
                            if let Some(v) = get_attr_cow(attr_slice, b"value") {
                                if !v.is_empty() {
                                    forms_buf.push(b'=');
                                    append_one_line(&mut forms_buf, &v, 60);
                                }
                            }
                        }
                        forms_buf.push(b')');
                    }
                    b"meta" => {
                        let name = get_attr_cow(attr_slice, b"name")
                            .filter(|s| !s.is_empty())
                            .or_else(|| get_attr_cow(attr_slice, b"property").filter(|s| !s.is_empty()));
                        let content = get_attr_cow(attr_slice, b"content").filter(|s| !s.is_empty());
                        if let (Some(nm), Some(ct)) = (name, content) {
                            metas_buf.extend_from_slice(b"- ");
                            metas_buf.extend_from_slice(&nm);
                            metas_buf.push(b'=');
                            append_one_line(&mut metas_buf, &ct, 120);
                            metas_buf.push(b'\n');
                        }
                    }
                    b"a" | b"link" => {
                        if let Some(h) = get_attr_cow(attr_slice, b"href") {
                            if !h.is_empty() && !seen_link.contains(&h) {
                                unique_link_count += 1;
                                if unique_link_count <= 100 {
                                    links_buf.extend_from_slice(b"- ");
                                    links_buf.extend_from_slice(&h);
                                    links_buf.push(b'\n');
                                }
                                seen_link.insert(h);
                            }
                        }
                    }
                    _ => {}
                }
            } else if tag == b"form" && in_form {
                forms_buf.push(b'\n');
                in_form = false;
            }
        }

        if skip_depth > 0 {
            continue;
        }

        let out = if in_anchor && tag != b"a" {
            &mut anchor_buf
        } else {
            &mut md_raw
        };
        if !is_close {
            match tag {
                b"h1" => out.extend_from_slice(b"\n\n# "),
                b"h2" => out.extend_from_slice(b"\n\n## "),
                b"h3" => out.extend_from_slice(b"\n\n### "),
                b"h4" => out.extend_from_slice(b"\n\n#### "),
                b"h5" => out.extend_from_slice(b"\n\n##### "),
                b"h6" => out.extend_from_slice(b"\n\n###### "),
                b"title" => out.extend_from_slice(b"\n\n# "),
                b"p" | b"div" | b"section" | b"article" | b"header" | b"footer" | b"main"
                | b"ul" | b"ol" | b"table" | b"tr" | b"blockquote" => out.extend_from_slice(b"\n\n"),
                b"br" => out.push(b'\n'),
                b"hr" => out.extend_from_slice(b"\n\n---\n\n"),
                b"li" => out.extend_from_slice(b"\n- "),
                b"strong" | b"b" => out.extend_from_slice(b"**"),
                b"em" | b"i" => out.push(b'*'),
                b"code" if !in_pre => out.push(b'`'),
                b"pre" => {
                    in_pre = true;
                    pre_buf.clear();
                }
                b"a" => {
                    in_anchor = true;
                    anchor_buf.clear();
                    anchor_href = get_attr_cow(attr_slice, b"href").unwrap_or(Cow::Borrowed(&[]));
                }
                b"img" => {
                    if let Some(src_val) = get_attr_cow(attr_slice, b"src") {
                        if !src_val.is_empty() {
                            out.extend_from_slice(b"![");
                            if let Some(alt) = get_attr_cow(attr_slice, b"alt") {
                                out.extend_from_slice(&alt);
                            }
                            out.extend_from_slice(b"](");
                            out.extend_from_slice(&src_val);
                            out.push(b')');
                        }
                    }
                }
                _ => {}
            }
        } else {
            match tag {
                b"h1" | b"h2" | b"h3" | b"h4" | b"h5" | b"h6" | b"title"
                | b"p" | b"div" | b"section" | b"article" | b"header" | b"footer" | b"main"
                | b"ul" | b"ol" | b"table" | b"tr" | b"blockquote" => out.extend_from_slice(b"\n\n"),
                b"strong" | b"b" => out.extend_from_slice(b"**"),
                b"em" | b"i" => out.push(b'*'),
                b"code" if !in_pre => out.push(b'`'),
                b"pre" if in_pre => {
                    in_pre = false;
                    let trimmed = trim_ascii_ws(&pre_buf);
                    md_raw.extend_from_slice(b"\n\n```\n");
                    md_raw.extend_from_slice(trimmed);
                    md_raw.extend_from_slice(b"\n```\n\n");
                    pre_buf.clear();
                }
                b"a" if in_anchor => {
                    in_anchor = false;
                    let trimmed = trim_ascii_ws(&anchor_buf);
                    if !anchor_href.is_empty() && !trimmed.is_empty() {
                        md_raw.push(b'[');
                        md_raw.extend_from_slice(trimmed);
                        md_raw.extend_from_slice(b"](");
                        md_raw.extend_from_slice(&anchor_href);
                        md_raw.push(b')');
                    } else {
                        md_raw.extend_from_slice(trimmed);
                    }
                    anchor_buf.clear();
                    anchor_href = Cow::Borrowed(&[]);
                }
                _ => {}
            }
        }
    }

    if in_form {
        forms_buf.push(b'\n');
    }

    let md = collapse_markdown_ws(md_raw);
    let recon = if extract_recon {
        if unique_link_count > 100 {
            let more = format!("- … ({} more)\n", unique_link_count - 100);
            links_buf.extend_from_slice(more.as_bytes());
        }
        assemble_recon(&comments_buf, &scripts_buf, &endpoints_buf, &forms_buf, &metas_buf, &links_buf)
    } else {
        Vec::new()
    };
    (md, recon)
}

fn assemble_recon(
    comments: &[u8],
    scripts: &[u8],
    endpoints: &[u8],
    forms: &[u8],
    metas: &[u8],
    links: &[u8],
) -> Vec<u8> {
    let total = comments.len() + scripts.len() + endpoints.len() + forms.len() + metas.len() + links.len();
    if total == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(total + 192);
    out.extend_from_slice(b"=== RECON ===");
    for (title, body) in [
        (b"COMMENTS" as &[u8], comments),
        (b"SCRIPTS (src)", scripts),
        (b"INLINE ENDPOINTS", endpoints),
        (b"FORMS", forms),
        (b"META", metas),
        (b"LINKS", links),
    ] {
        if body.is_empty() {
            continue;
        }
        out.extend_from_slice(b"\n\n## ");
        out.extend_from_slice(title);
        out.push(b'\n');
        out.extend_from_slice(body);
    }
    out
}

fn collapse_markdown_ws(mut b: Vec<u8>) -> Vec<u8> {
    let mut w = 0usize;
    let mut has_out = false;
    let mut pending_space = false;
    let mut pending_nl = false;
    for r in 0..b.len() {
        let c = b[r];
        match c {
            b' ' | b'\t' => {
                if has_out && !pending_nl {
                    pending_space = true;
                }
            }
            b'\n' => {
                if has_out {
                    pending_nl = true;
                    pending_space = false;
                }
            }
            _ => {
                if pending_nl {
                    b[w] = b'\n';
                    w += 1;
                    pending_nl = false;
                } else if pending_space {
                    b[w] = b' ';
                    w += 1;
                    pending_space = false;
                }
                b[w] = c;
                w += 1;
                has_out = true;
            }
        }
    }
    b.truncate(w);
    let trimmed = trim_ascii_ws(&b);
    if trimmed.len() == b.len() {
        b
    } else {
        trimmed.to_vec()
    }
}

#[inline(always)]
fn trim_ascii_ws(b: &[u8]) -> &[u8] {
    let mut s = 0usize;
    let mut e = b.len();
    while s < e && b[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && b[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    &b[s..e]
}

fn decode_entities_into(src: &[u8], out: &mut Vec<u8>, nl_to_space: bool) {
    // Fast path: if no '&' and (no '\n' or !nl_to_space), bulk memcpy!
    let has_amp = find_byte_fast(src, 0, b'&') < src.len();
    if !has_amp {
        if !nl_to_space {
            out.extend_from_slice(src);
            return;
        }
        let mut i = 0;
        while i < src.len() {
            let nl = find_byte_fast(src, i, b'\n');
            out.extend_from_slice(&src[i..nl]);
            if nl < src.len() {
                out.push(b' ');
                i = nl + 1;
            } else {
                break;
            }
        }
        return;
    }
    let mut i = 0usize;
    let n = src.len();
    while i < n {
        let c = src[i];
        if c == b'\n' && nl_to_space {
            out.push(b' ');
            i += 1;
            continue;
        }
        if c == b'&' {
            if let Some((decoded, consumed)) = try_decode_entity(&src[i..]) {
                out.extend_from_slice(decoded.as_bytes());
                i += consumed;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
}

#[inline]
fn try_decode_entity(s: &[u8]) -> Option<(&'static str, usize)> {
    if s.starts_with(b"&amp;") {
        Some(("&", 5))
    } else if s.starts_with(b"&lt;") {
        Some(("<", 4))
    } else if s.starts_with(b"&gt;") {
        Some((">", 4))
    } else if s.starts_with(b"&quot;") {
        Some(("\"", 6))
    } else if s.starts_with(b"&#39;") {
        Some(("'", 5))
    } else if s.starts_with(b"&apos;") {
        Some(("'", 6))
    } else if s.starts_with(b"&nbsp;") {
        Some(("\u{00a0}", 6))
    } else {
        None
    }
}

fn append_one_line(dst: &mut Vec<u8>, src: &[u8], max_len: usize) {
    let start = dst.len();
    let mut in_space = false;
    let mut has_out = false;
    let text = String::from_utf8_lossy(src);
    for ch in text.chars() {
        if ch.is_whitespace() {
            if has_out {
                in_space = true;
            }
            continue;
        }
        if in_space {
            if dst.len() - start >= max_len {
                dst.extend_from_slice("…".as_bytes());
                return;
            }
            dst.push(b' ');
            in_space = false;
        }
        let mut buf = [0u8; 4];
        let enc = ch.encode_utf8(&mut buf);
        if (dst.len() - start) + enc.len() > max_len {
            let rem = max_len.saturating_sub(dst.len() - start);
            if rem > 0 {
                dst.extend_from_slice(&enc.as_bytes()[..rem]);
            }
            dst.extend_from_slice("…".as_bytes());
            return;
        }
        dst.extend_from_slice(enc.as_bytes());
        has_out = true;
    }
}

#[inline]
fn get_attr_cow<'a>(attrs: &'a [u8], target: &[u8]) -> Option<Cow<'a, [u8]>> {
    let n = attrs.len();
    let mut i = 0usize;
    while i < n {
        while i < n && (attrs[i].is_ascii_whitespace() || attrs[i] == b'/') {
            i += 1;
        }
        let ks = i;
        while i < n && !attrs[i].is_ascii_whitespace() && attrs[i] != b'=' && attrs[i] != b'/' {
            i += 1;
        }
        let ke = i;
        while i < n && attrs[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut vs = i;
        let mut ve = i;
        if i < n && attrs[i] == b'=' {
            i += 1;
            while i < n && attrs[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < n && (attrs[i] == b'"' || attrs[i] == b'\'') {
                let q = attrs[i];
                i += 1;
                vs = i;
                while i < n && attrs[i] != q {
                    i += 1;
                }
                ve = i;
                if i < n {
                    i += 1;
                }
            } else {
                vs = i;
                while i < n && !attrs[i].is_ascii_whitespace() {
                    i += 1;
                }
                ve = i;
            }
        }
        if ke - ks == target.len() && attrs[ks..ke].eq_ignore_ascii_case(target) {
            let raw = &attrs[vs..ve];
            if find_byte_fast(raw, 0, b'&') >= raw.len() {
                return Some(Cow::Borrowed(raw));
            }
            let mut decoded = Vec::with_capacity(raw.len());
            decode_entities_into(raw, &mut decoded, false);
            return Some(Cow::Owned(decoded));
        }
    }
    None
}

#[inline]
fn find_tag_end(src: &[u8], mut i: usize) -> usize {
    let n = src.len();
    let mut q: u8 = 0;
    while i < n {
        let c = src[i];
        if q != 0 {
            if c == q {
                q = 0;
            }
        } else if c == b'"' || c == b'\'' {
            q = c;
        } else if c == b'>' {
            return i;
        }
        i += 1;
    }
    n
}

#[inline]
fn find_byte_fast(src: &[u8], start: usize, needle: u8) -> usize {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if src.len().saturating_sub(start) >= 32 && std::is_x86_feature_detected!("avx2") {
            return unsafe { find_byte_avx2(src, start, needle) };
        }
    }
    let mut i = start;
    while i < src.len() {
        if src[i] == needle {
            return i;
        }
        i += 1;
    }
    src.len()
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn find_byte_avx2(src: &[u8], start: usize, needle: u8) -> usize {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let vn = _mm256_set1_epi8(needle as i8);
    let ptr = src.as_ptr();
    let n = src.len();
    let mut i = start;
    while i + 32 <= n {
        let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
        let mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, vn)) as u32;
        if mask != 0 {
            return i + mask.trailing_zeros() as usize;
        }
        i += 32;
    }
    while i < n {
        if src[i] == needle {
            return i;
        }
        i += 1;
    }
    n
}

fn find_subslice(hay: &[u8], start: usize, pat: &[u8]) -> Option<usize> {
    if pat.is_empty() || start + pat.len() > hay.len() {
        return None;
    }
    let first = pat[0];
    let mut i = start;
    while i + pat.len() <= hay.len() {
        let pos = find_byte_fast(hay, i, first);
        if pos + pat.len() > hay.len() {
            return None;
        }
        if &hay[pos..pos + pat.len()] == pat {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

fn find_ascii_ci(hay: &[u8], start: usize, pat_lower: &[u8]) -> Option<usize> {
    if pat_lower.is_empty() || start + pat_lower.len() > hay.len() {
        return None;
    }
    let first = pat_lower[0];
    let mut i = start;
    while i + pat_lower.len() <= hay.len() {
        let pos = find_byte_fast(hay, i, first);
        if pos + pat_lower.len() > hay.len() {
            return None;
        }
        if hay[pos..pos + pat_lower.len()].eq_ignore_ascii_case(pat_lower) {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_scan_matches_js_snippets() {
        let js = br#"fetch("/api/v1/items"); var u = 'https://example.com/auth?x=1'; var s = "/x"; var ok = `/admin/panel`;"#;
        let mut out = Vec::new();
        scan_endpoints(js, 40, &mut out);
        let got: Vec<&str> = out
            .iter()
            .map(|&(s, l)| std::str::from_utf8(&js[s as usize..(s + l) as usize]).unwrap())
            .collect();
        assert_eq!(got, vec!["/api/v1/items", "https://example.com/auth?x=1", "/admin/panel"]);
    }

    #[test]
    fn streaming_html_renders_markdown_and_recon() {
        let html = br#"<html><head><title>Guide</title><meta name="generator" content="Acme 1.2"></head><body><!-- build 42 --><p>Hello <b>world</b> &amp; <a href="/docs/1">link</a></p><form action="/login" method="post"><input name="u"><input name="csrf" type="hidden" value="abc"></form><script>fetch("/api/v1/items")</script></body></html>"#;
        let (md, recon) = parse_html_streaming(html, true);
        let md_s = String::from_utf8(md).unwrap();
        let recon_s = String::from_utf8(recon).unwrap();
        assert!(md_s.contains("# Guide"));
        assert!(md_s.contains("Hello **world** & [link](/docs/1)"));
        assert!(recon_s.contains("## COMMENTS\n- build 42\n"));
        assert!(recon_s.contains("## INLINE ENDPOINTS\n- /api/v1/items\n"));
        assert!(recon_s.contains("## FORMS\n- POST /login → u(input) csrf(hidden=abc)\n"));
        assert!(recon_s.contains("## META\n- generator=Acme 1.2\n"));
        assert!(recon_s.contains("## LINKS\n- /docs/1\n"));
    }
}
