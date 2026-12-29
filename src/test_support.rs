// SPDX-License-Identifier: GPL-3.0-only
// Pure-Rust DEX fixture builder used by unit tests.

use crate::dex::*;
use crate::verify::checksums;
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone)]
pub struct TestMethod {
    pub name: String,
    pub return_desc: &'static str,
    pub param_descs: Vec<&'static str>,
    pub registers: u16,
    pub insns: Vec<u16>,
    pub tries: Vec<TryItem>,
    pub handlers: Vec<CatchHandler>,
    pub with_debug: bool,
}

impl TestMethod {
    pub fn static_int(name: &str, regs: u16, insns: Vec<u16>) -> Self {
        Self {
            name: name.to_string(),
            return_desc: "I",
            param_descs: vec!["I", "I"],
            registers: regs,
            insns,
            tries: Vec::new(),
            handlers: Vec::new(),
            with_debug: true,
        }
    }
}

pub struct BuiltDex {
    pub bytes: Vec<u8>,
}

pub fn build_dex(methods: &[TestMethod]) -> BuiltDex {
    assert!(!methods.is_empty());
    let mut name_set = BTreeSet::new();
    let mut type_set = BTreeSet::new();
    type_set.insert("Lcom/test/Gen;".to_string());
    type_set.insert("Ljava/lang/Object;".to_string());
    for m in methods {
        name_set.insert(m.name.clone());
        type_set.insert(m.return_desc.to_string());
        for &p in &m.param_descs {
            type_set.insert(p.to_string());
        }
        name_set.insert(shorty_for(m.return_desc, &m.param_descs));
    }
    for t in &type_set {
        name_set.insert(t.clone());
    }
    name_set.insert("Gen.java".to_string());
    let strings: Vec<String> = name_set.into_iter().collect();
    let str_idx: HashMap<&str, u32> = strings
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i as u32))
        .collect();

    let mut types: Vec<String> = type_set.into_iter().collect();
    types.sort_by_key(|t| str_idx[t.as_str()]);
    let type_idx: HashMap<&str, u32> = types
        .iter()
        .enumerate()
        .map(|(i, t)| (t.as_str(), i as u32))
        .collect();

    let mut protos: Vec<(u32, Vec<u16>, String)> = Vec::new();
    for m in methods {
        let ret = type_idx[m.return_desc];
        let params: Vec<u16> = m.param_descs.iter().map(|p| type_idx[p] as u16).collect();
        let shorty = shorty_for(m.return_desc, &m.param_descs);
        if !protos.iter().any(|p| p.0 == ret && p.1 == params) {
            protos.push((ret, params, shorty));
        }
    }
    protos.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let proto_lookup: HashMap<(u32, Vec<u16>), u16> = protos
        .iter()
        .enumerate()
        .map(|(i, p)| ((p.0, p.1.clone()), i as u16))
        .collect();

    let class_type_idx = type_idx["Lcom/test/Gen;"] as u16;
    let mut mids: Vec<(u16, u32, u16, usize)> = Vec::new();
    for (i, m) in methods.iter().enumerate() {
        let params: Vec<u16> = m.param_descs.iter().map(|p| type_idx[p] as u16).collect();
        let proto_idx = proto_lookup[&(type_idx[m.return_desc], params)];
        mids.push((class_type_idx, str_idx[m.name.as_str()], proto_idx, i));
    }
    mids.sort_by_key(|x| (x.0, x.1, x.2));

    let mut code_off_iter: HashMap<usize, u32> = HashMap::new();
    let mut debug_off_iter: HashMap<usize, u32> = HashMap::new();
    let mut final_bytes = Vec::new();

    for round in 0..12 {
        let mut fixed_off = 112usize;
        let string_ids_off = take_off(&mut fixed_off, strings.len(), 4);
        let type_ids_off = take_off(&mut fixed_off, types.len(), 4);
        let proto_ids_off = take_off(&mut fixed_off, protos.len(), 12);
        let method_ids_off = take_off(&mut fixed_off, mids.len(), 8);
        let class_defs_off = take_off(&mut fixed_off, 1, 32);
        let data_off = align4(fixed_off);
        let mut pos = data_off;

        let mut type_lists: Vec<(u16, Vec<u8>)> = Vec::new();
        for (pi, p) in protos.iter().enumerate() {
            if !p.1.is_empty() {
                let mut b = Vec::new();
                b.extend_from_slice(&(p.1.len() as u32).to_le_bytes());
                for &t in &p.1 {
                    b.extend_from_slice(&t.to_le_bytes());
                }
                while b.len() % 4 != 0 {
                    b.push(0);
                }
                type_lists.push((pi as u16, b));
            }
        }
        let type_list_section_off = if type_lists.is_empty() { 0 } else { pos as u32 };
        let mut proto_param_off = HashMap::new();
        for (pi, b) in &type_lists {
            proto_param_off.insert(*pi, pos as u32);
            pos += b.len();
        }

        let class_data_off = pos as u32;
        let class_data = encode_class_data(&mids, &code_off_iter);
        pos += class_data.len();
        pos = align4(pos);
        let code_section_off = pos as u32;
        let mut code_blobs = Vec::new();
        for &(_, _, _, input_idx) in &mids {
            pos = align4(pos);
            code_off_iter.insert(input_idx, pos as u32);
            let m = &methods[input_idx];
            let dbg_off = if m.with_debug {
                debug_off_iter.get(&input_idx).copied().unwrap_or(0)
            } else {
                0
            };
            let blob = encode_code_item(m, dbg_off);
            pos += blob.len();
            code_blobs.push((input_idx, blob));
        }
        code_blobs.sort_by_key(|(idx, _)| code_off_iter[idx]);

        pos = align4(pos);
        let string_data_section_off = pos as u32;
        let mut string_blobs = Vec::new();
        for s in &strings {
            let units: Vec<u16> = s.encode_utf16().collect();
            let mut b = Vec::new();
            write_uleb(units.len() as u32, &mut b);
            for &u in &units {
                if u == 0 {
                    b.extend_from_slice(&[0xc0, 0x80]);
                } else if u <= 0x7f {
                    b.push(u as u8);
                } else if u <= 0x7ff {
                    b.push(0xc0 | (u >> 6) as u8);
                    b.push(0x80 | (u & 0x3f) as u8);
                } else {
                    b.push(0xe0 | (u >> 12) as u8);
                    b.push(0x80 | ((u >> 6) & 0x3f) as u8);
                    b.push(0x80 | (u & 0x3f) as u8);
                }
            }
            b.push(0);
            string_blobs.push(b);
        }
        let mut string_offsets = Vec::new();
        let mut spos = pos;
        for b in &string_blobs {
            string_offsets.push(spos as u32);
            spos += b.len();
        }
        pos = spos;

        let debug_section_off = pos as u32;
        let mut new_debug_offsets = HashMap::new();
        let mut debug_count = 0u32;
        for &(_, _, _, input_idx) in &mids {
            let m = &methods[input_idx];
            if m.with_debug {
                new_debug_offsets.insert(input_idx, pos as u32);
                let dbg = make_debug(m);
                pos += dbg.len();
                debug_count += 1;
            }
        }
        pos = align4(pos);
        let map_off = pos as u32;

        let mut map_entries: Vec<(u16, u32, u32)> = vec![
            (0x0000, 1, 0),
            (0x0001, strings.len() as u32, string_ids_off as u32),
            (0x0002, types.len() as u32, type_ids_off as u32),
            (0x0003, protos.len() as u32, proto_ids_off as u32),
            (0x0005, mids.len() as u32, method_ids_off as u32),
            (0x0006, 1, class_defs_off as u32),
        ];
        if !type_lists.is_empty() {
            map_entries.push((0x1001, type_lists.len() as u32, type_list_section_off));
        }
        map_entries.push((0x2000, 1, class_data_off));
        map_entries.push((0x2001, code_blobs.len() as u32, code_section_off));
        map_entries.push((0x2002, strings.len() as u32, string_data_section_off));
        if debug_count > 0 {
            map_entries.push((0x2003, debug_count, debug_section_off));
        }
        map_entries.push((0x1000, 1, map_off));
        map_entries.sort_by_key(|x| x.2);

        let mut map_blob = Vec::new();
        map_blob.extend_from_slice(&(map_entries.len() as u32).to_le_bytes());
        for &(kind, size, off) in &map_entries {
            map_blob.extend_from_slice(&kind.to_le_bytes());
            map_blob.extend_from_slice(&0u16.to_le_bytes());
            map_blob.extend_from_slice(&size.to_le_bytes());
            map_blob.extend_from_slice(&off.to_le_bytes());
        }
        let file_size = map_off as usize + map_blob.len();
        let data_size = file_size - data_off;
        let mut out = vec![0u8; file_size];
        out[0..8].copy_from_slice(b"dex\n035\0");
        put32(&mut out, 32, file_size as u32);
        put32(&mut out, 36, 112);
        put32(&mut out, 40, 0x12345678);
        put32(&mut out, 52, map_off);
        put32(&mut out, 56, strings.len() as u32);
        put32(&mut out, 60, string_ids_off as u32);
        put32(&mut out, 64, types.len() as u32);
        put32(&mut out, 68, type_ids_off as u32);
        put32(&mut out, 72, protos.len() as u32);
        put32(&mut out, 76, proto_ids_off as u32);
        put32(&mut out, 88, mids.len() as u32);
        put32(&mut out, 92, method_ids_off as u32);
        put32(&mut out, 96, 1);
        put32(&mut out, 100, class_defs_off as u32);
        put32(&mut out, 104, data_size as u32);
        put32(&mut out, 108, data_off as u32);

        for (i, off) in string_offsets.iter().enumerate() {
            put32(&mut out, string_ids_off + i * 4, *off);
        }
        for (i, t) in types.iter().enumerate() {
            put32(&mut out, type_ids_off + i * 4, str_idx[t.as_str()]);
        }
        for (i, p) in protos.iter().enumerate() {
            let base = proto_ids_off + i * 12;
            put32(&mut out, base, str_idx[p.2.as_str()]);
            put32(&mut out, base + 4, p.0);
            put32(
                &mut out,
                base + 8,
                proto_param_off.get(&(i as u16)).copied().unwrap_or(0),
            );
        }
        for (i, (c, n, pr, _)) in mids.iter().enumerate() {
            let base = method_ids_off + i * 8;
            out[base..base + 2].copy_from_slice(&c.to_le_bytes());
            out[base + 2..base + 4].copy_from_slice(&pr.to_le_bytes());
            put32(&mut out, base + 4, *n);
        }
        let cd = class_defs_off;
        put32(&mut out, cd, u32::from(class_type_idx));
        put32(&mut out, cd + 4, ACC_PUBLIC);
        put32(&mut out, cd + 8, type_idx["Ljava/lang/Object;"]);
        put32(&mut out, cd + 16, str_idx["Gen.java"]);
        put32(&mut out, cd + 24, class_data_off);

        let mut write_pos = data_off;
        for (_, b) in &type_lists {
            out[write_pos..write_pos + b.len()].copy_from_slice(b);
            write_pos += b.len();
        }
        out[write_pos..write_pos + class_data.len()].copy_from_slice(&class_data);
        write_pos += class_data.len();
        write_pos = align4(write_pos);
        for (_, b) in &code_blobs {
            write_pos = align4(write_pos);
            out[write_pos..write_pos + b.len()].copy_from_slice(b);
            write_pos += b.len();
        }
        write_pos = align4(write_pos);
        for b in &string_blobs {
            out[write_pos..write_pos + b.len()].copy_from_slice(b);
            write_pos += b.len();
        }
        for &(_, _, _, input_idx) in &mids {
            if methods[input_idx].with_debug {
                let dbg = make_debug(&methods[input_idx]);
                out[write_pos..write_pos + dbg.len()].copy_from_slice(&dbg);
                write_pos += dbg.len();
            }
        }
        write_pos = align4(write_pos);
        assert_eq!(write_pos, map_off as usize);
        out[write_pos..write_pos + map_blob.len()].copy_from_slice(&map_blob);

        checksums(&mut out);
        let converged = round >= 3 && debug_off_iter == new_debug_offsets;
        final_bytes = out;
        if converged {
            break;
        }
        debug_off_iter = new_debug_offsets;
    }
    BuiltDex { bytes: final_bytes }
}

fn encode_class_data(
    mids: &[(u16, u32, u16, usize)],
    code_off_iter: &HashMap<usize, u32>,
) -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(0, &mut b);
    write_uleb(0, &mut b);
    write_uleb(mids.len() as u32, &mut b);
    write_uleb(0, &mut b);
    let mut prev = 0u32;
    for (i, (_, _, _, input_idx)) in mids.iter().enumerate() {
        let method_idx = i as u32;
        write_uleb(method_idx - prev, &mut b);
        prev = method_idx;
        write_uleb(ACC_PUBLIC | ACC_STATIC, &mut b);
        write_uleb(
            code_off_iter.get(input_idx).copied().unwrap_or(0x1000),
            &mut b,
        );
    }
    b
}

fn encode_code_item(m: &TestMethod, debug_off: u32) -> Vec<u8> {
    let ins_size: u16 = m
        .param_descs
        .iter()
        .map(|p| if *p == "J" || *p == "D" { 2u16 } else { 1 })
        .sum();
    let mut handler_bytes = Vec::new();
    let mut handler_offsets = Vec::new();
    if !m.tries.is_empty() {
        write_uleb(m.handlers.len() as u32, &mut handler_bytes);
        for h in &m.handlers {
            handler_offsets.push(handler_bytes.len());
            write_sleb(
                if h.catch_all.is_some() {
                    -(h.typed.len() as i32)
                } else {
                    h.typed.len() as i32
                },
                &mut handler_bytes,
            );
            for &(t, a) in &h.typed {
                write_uleb(t, &mut handler_bytes);
                write_uleb(a, &mut handler_bytes);
            }
            if let Some(a) = h.catch_all {
                write_uleb(a, &mut handler_bytes);
            }
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(&m.registers.to_le_bytes());
    out.extend_from_slice(&ins_size.to_le_bytes());
    out.extend_from_slice(&m.registers.min(16).to_le_bytes());
    out.extend_from_slice(&(m.tries.len() as u16).to_le_bytes());
    out.extend_from_slice(&debug_off.to_le_bytes());
    out.extend_from_slice(&(m.insns.len() as u32).to_le_bytes());
    for &u in &m.insns {
        out.extend_from_slice(&u.to_le_bytes());
    }
    if !m.tries.is_empty() {
        if m.insns.len() % 2 != 0 {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        for (i, tr) in m.tries.iter().enumerate() {
            let _ = tr.handler_off;
            let rel = handler_offsets.get(i).copied().unwrap_or(0);
            out.extend_from_slice(&tr.start_addr.to_le_bytes());
            out.extend_from_slice(&tr.insn_count.to_le_bytes());
            out.extend_from_slice(&(rel as u16).to_le_bytes());
        }
        out.extend_from_slice(&handler_bytes);
    }
    out
}

fn make_debug(m: &TestMethod) -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(10, &mut b);
    write_uleb(m.param_descs.len() as u32, &mut b);
    for _ in &m.param_descs {
        write_uleb(0, &mut b);
    }
    b.push(0x0e);
    if m.insns.len() > 4 {
        b.push(0x0a + 34);
        b.push(0x0a + 4);
    }
    b.push(0x00);
    b
}

fn shorty_for(ret: &str, params: &[&str]) -> String {
    let l = |s: &str| -> char {
        if s.starts_with('L') || s.starts_with('[') {
            'L'
        } else {
            s.chars().next().unwrap()
        }
    };
    let mut s = String::new();
    s.push(l(ret));
    for p in params {
        s.push(l(p));
    }
    s
}
fn take_off(pos: &mut usize, count: usize, item_size: usize) -> usize {
    if count == 0 {
        return 0;
    }
    *pos = align4(*pos);
    let off = *pos;
    *pos += count * item_size;
    off
}
fn align4(v: usize) -> usize {
    (v + 3) & !3
}
fn put32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
