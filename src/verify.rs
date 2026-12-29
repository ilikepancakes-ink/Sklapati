// SPDX-License-Identifier: GPL-3.0-only

use crate::debug::{read_debug_info, DebugEvent};
use crate::dex::*;
use crate::error::{Error, Result};
use crate::ir::{MethodIr, NodeKind};
use crate::lint::check_runtime_bugs;
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy)]
pub struct VerifyOptions {
    pub strict: bool,
    pub deny_runtime_bugs: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            strict: true,
            deny_runtime_bugs: false,
        }
    }
}

pub fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a = 1u32;
    let mut b = 0u32;
    for chunk in bytes.chunks(5552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

pub fn checksums(out: &mut [u8]) {
    let digest = Sha1::digest(&out[32..]);
    out[12..32].copy_from_slice(&digest);
    let adler = adler32(&out[12..]);
    out[8..12].copy_from_slice(&adler.to_le_bytes());
}

pub fn verify_dex<'a>(bytes: &'a [u8], options: &VerifyOptions) -> Result<DexFile<'a>> {
    let dex = DexFile::parse(bytes)?;
    if options.strict {
        let expected_sig = Sha1::digest(&bytes[32..]);
        if bytes[12..32] != expected_sig[..] {
            return Err(Error::verify(
                "E1001",
                "DEX SHA-1 signature mismatch (stale or tampered file)",
            ));
        }
        let expected_adler = adler32(&bytes[12..]);
        let actual_adler = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if actual_adler != expected_adler {
            return Err(Error::verify("E1002", "DEX Adler-32 checksum mismatch"));
        }
    }
    verify_sections(&dex)?;
    verify_strings_and_types(&dex)?;
    verify_protos_fields_methods(&dex)?;
    verify_classes_and_code(&dex, options)?;
    Ok(dex)
}

fn verify_sections(dex: &DexFile<'_>) -> Result<()> {
    let h = &dex.header;
    if (h.link_size == 0) != (h.link_off == 0) {
        return Err(Error::verify(
            "E1003",
            "link_size and link_off must both be zero or non-zero",
        ));
    }
    if h.map_off == 0 || dex.map.is_empty() {
        return Err(Error::verify(
            "E1004",
            "strict DEX files must contain a non-empty map_list",
        ));
    }
    if dex.map.iter().filter(|m| m.kind == TYPE_MAP_LIST).count() != 1 {
        return Err(Error::verify(
            "E1005",
            "map_list must contain one TYPE_MAP_LIST entry",
        ));
    }
    let map_entry = dex.map.iter().find(|m| m.kind == TYPE_MAP_LIST).unwrap();
    let map_bytes = 4u64 + 12u64 * dex.map.len() as u64;
    if map_entry.offset != h.map_off || map_bytes > u64::from(h.file_size) - u64::from(h.map_off) {
        return Err(Error::verify(
            "E1006",
            "map_list size/offset exceeds file bounds",
        ));
    }
    if map_entry.size != 1 {
        return Err(Error::verify("E1007", "map_list map_item size must be 1"));
    }

    for m in &dex.map {
        if m.size == 0 {
            return Err(Error::verify(
                "E1008",
                format!("map item kind {:#x} has zero size", m.kind),
            ));
        }
        if !matches!(m.kind, 0x0000..=0x0008 | 0x1000..=0x1003 | 0x2000..=0x2006) {
            return Err(Error::verify(
                "E1009",
                format!("unknown map_list type {:#x}", m.kind),
            ));
        }
        if u64::from(m.offset) >= u64::from(h.file_size) {
            return Err(Error::verify("E1010", "map_list entry offset outside file"));
        }
        if m.kind >= 0x2000
            && (m.offset < h.data_off || m.offset >= h.data_off.saturating_add(h.data_size))
        {
            return Err(Error::verify(
                "E1011",
                "data map entry lies outside data section",
            ));
        }
    }

    let mut fixed: Vec<(&str, u32, u32)> = vec![("header", 0, h.header_size)];
    for (name, off, size, unit) in [
        ("string_ids", h.string_ids_off, h.string_ids_size, 4u32),
        ("type_ids", h.type_ids_off, h.type_ids_size, 4),
        ("proto_ids", h.proto_ids_off, h.proto_ids_size, 12),
        ("field_ids", h.field_ids_off, h.field_ids_size, 8),
        ("method_ids", h.method_ids_off, h.method_ids_size, 8),
        ("class_defs", h.class_defs_off, h.class_defs_size, 32),
    ] {
        let map_kind = match name {
            "string_ids" => 0x0001,
            "type_ids" => 0x0002,
            "proto_ids" => 0x0003,
            "field_ids" => 0x0004,
            "method_ids" => 0x0005,
            _ => 0x0006,
        };
        if size > 0 {
            fixed.push((name, off, size * unit));
            let matching: Vec<_> = dex.map.iter().filter(|m| m.kind == map_kind).collect();
            if matching.len() != 1 || matching[0].offset != off || matching[0].size != size {
                return Err(Error::verify(
                    "E1012",
                    format!("map_list entry mismatch for {name}"),
                ));
            }
        } else if dex.map.iter().any(|m| m.kind == map_kind) {
            return Err(Error::verify(
                "E1013",
                format!("map_list lists empty section {name}"),
            ));
        }
    }
    fixed.push(("map_list", h.map_off, map_bytes as u32));
    match dex.map.iter().find(|m| m.kind == 0x0000) {
        Some(m) if m.offset == 0 && m.size == 1 => {}
        _ => {
            return Err(Error::verify(
                "E1014",
                "header map item must be offset 0, size 1",
            ))
        }
    }
    fixed.sort_by_key(|x| x.1);
    for pair in fixed.windows(2) {
        if u64::from(pair[0].1) + u64::from(pair[0].2) > u64::from(pair[1].1) {
            return Err(Error::verify(
                "E1015",
                format!("{} overlaps {}", pair[0].0, pair[1].0),
            ));
        }
    }
    let data_end = u64::from(h.data_off) + u64::from(h.data_size);
    if h.data_size > 0 && data_end != u64::from(h.file_size) {
        return Err(Error::verify(
            "E1016",
            "data section must extend to file_size",
        ));
    }
    for &(name, off, len) in fixed.iter().filter(|x| x.0 != "map_list") {
        if h.data_size > 0
            && u64::from(off) + u64::from(len) > u64::from(h.data_off)
            && u64::from(off) < data_end
        {
            return Err(Error::verify(
                "E1017",
                format!("{name} overlaps data section"),
            ));
        }
    }
    Ok(())
}

fn verify_strings_and_types(dex: &DexFile<'_>) -> Result<()> {
    for w in dex.strings.windows(2) {
        if w[0] >= w[1] {
            return Err(Error::verify(
                "E1020",
                "string_ids are not strictly sorted by UTF-16 code unit",
            ));
        }
    }
    let str_count = dex.strings.len() as u32;
    let mut prev_desc = None;
    for (i, t) in dex.type_ids.iter().enumerate() {
        if t.descriptor_idx >= str_count {
            return Err(Error::verify(
                "E1021",
                format!("type_id {i} descriptor_idx out of bounds"),
            ));
        }
        if prev_desc.is_some_and(|p| p >= t.descriptor_idx) {
            return Err(Error::verify(
                "E1022",
                "type_ids are not strictly sorted by descriptor string_idx",
            ));
        }
        prev_desc = Some(t.descriptor_idx);
        if !is_valid_type_descriptor(&dex.strings[t.descriptor_idx as usize], true) {
            return Err(Error::verify("E1023", "invalid type descriptor"));
        }
    }
    Ok(())
}

fn shorty_letter(desc: &[u16]) -> u16 {
    match desc.first().copied() {
        Some(c) if c == u16::from(b'L') || c == u16::from(b'[') => u16::from(b'L'),
        Some(c) => c,
        None => 0,
    }
}

fn is_wide_desc(desc: &[u16]) -> bool {
    desc == [u16::from(b'J')] || desc == [u16::from(b'D')]
}
fn type_word_width(desc: &[u16]) -> u32 {
    if is_wide_desc(desc) {
        2
    } else {
        1
    }
}

fn verify_protos_fields_methods(dex: &DexFile<'_>) -> Result<()> {
    let tc = dex.type_ids.len() as u32;
    let sc = dex.strings.len() as u32;
    let pc = dex.proto_ids.len() as u32;
    let mut last_proto: Option<(u32, Vec<u16>)> = None;
    for (i, p) in dex.proto_ids.iter().enumerate() {
        if p.shorty_idx >= sc || p.return_type_idx >= tc {
            return Err(Error::verify(
                "E1030",
                format!("proto_id {i} index out of bounds"),
            ));
        }
        let ret = dex.type_descriptor(p.return_type_idx).unwrap();
        let params = read_type_list(dex.bytes, p.parameters_off, dex.type_ids.len())
            .map_err(|_| Error::verify("E1031", format!("proto_id {i} invalid parameters_off")))?;
        for &pt in &params {
            if u32::from(pt) >= tc
                || dex.type_descriptor(u32::from(pt)).unwrap() == [u16::from(b'V')]
            {
                return Err(Error::verify("E1032", "proto parameter is invalid or void"));
            }
        }
        if params.len() > usize::from(u16::MAX) {
            return Err(Error::verify("E1033", "proto parameter count exceeds u16"));
        }
        let mut expected_shorty = vec![shorty_letter(ret)];
        expected_shorty.extend(
            params
                .iter()
                .map(|&pt| shorty_letter(dex.type_descriptor(u32::from(pt)).unwrap())),
        );
        if dex.strings[p.shorty_idx as usize] != expected_shorty {
            return Err(Error::verify(
                "E1034",
                "proto shorty descriptor does not match types",
            ));
        }
        let key = (p.return_type_idx, params);
        if last_proto.as_ref().is_some_and(|prev| prev >= &key) {
            return Err(Error::verify(
                "E1035",
                "proto_ids are not strictly sorted or unique",
            ));
        }
        last_proto = Some(key);
    }

    let mut last_field = None;
    for (i, f) in dex.field_ids.iter().enumerate() {
        if u32::from(f.class_idx) >= tc || u32::from(f.type_idx) >= tc || f.name_idx >= sc {
            return Err(Error::verify(
                "E1036",
                format!("field_id {i} index out of bounds"),
            ));
        }
        let class_desc = dex.type_descriptor(u32::from(f.class_idx)).unwrap();
        let ftype = dex.type_descriptor(u32::from(f.type_idx)).unwrap();
        if class_desc.first() != Some(&u16::from(b'L')) || ftype == [u16::from(b'V')] {
            return Err(Error::verify(
                "E1037",
                "field_id invalid class or void field type",
            ));
        }
        if !is_valid_member_name(&dex.strings[f.name_idx as usize], false, false) {
            return Err(Error::verify("E1038", "field_id invalid member name"));
        }
        let key = (f.class_idx, f.name_idx, f.type_idx);
        if last_field.is_some_and(|prev| prev >= key) {
            return Err(Error::verify(
                "E1039",
                "field_ids are not strictly sorted or unique",
            ));
        }
        last_field = Some(key);
    }

    let mut last_method = None;
    for (i, m) in dex.method_ids.iter().enumerate() {
        if u32::from(m.class_idx) >= tc || u32::from(m.proto_idx) >= pc || m.name_idx >= sc {
            return Err(Error::verify(
                "E1040",
                format!("method_id {i} index out of bounds"),
            ));
        }
        let class_desc = dex.type_descriptor(u32::from(m.class_idx)).unwrap();
        if !matches!(class_desc.first(), Some(&c) if c == u16::from(b'L') || c == u16::from(b'[')) {
            return Err(Error::verify(
                "E1041",
                "method defining type must be class or array descriptor",
            ));
        }
        if !is_valid_member_name(&dex.strings[m.name_idx as usize], true, true) {
            return Err(Error::verify("E1042", "method_id invalid method name"));
        }
        if dex.strings[m.name_idx as usize] == [60, 99, 108, 105, 110, 105, 116, 62]
            && dex
                .type_descriptor(dex.proto_ids[usize::from(m.proto_idx)].return_type_idx)
                .unwrap()
                != [u16::from(b'V')]
        {
            return Err(Error::verify("E1043", "<clinit> must return void"));
        }
        let key = (m.class_idx, m.name_idx, m.proto_idx);
        if last_method.is_some_and(|prev| prev >= key) {
            return Err(Error::verify(
                "E1044",
                "method_ids are not strictly sorted or unique",
            ));
        }
        last_method = Some(key);
    }
    Ok(())
}

fn verify_classes_and_code(dex: &DexFile<'_>, options: &VerifyOptions) -> Result<()> {
    let tc = dex.type_ids.len() as u32;
    let sc = dex.strings.len() as u32;
    let mut class_positions = HashMap::new();
    for (i, cd) in dex.class_defs.iter().enumerate() {
        if cd.class_idx >= tc {
            return Err(Error::verify("E1050", "class_def class_idx out of bounds"));
        }
        let desc = dex.type_descriptor(cd.class_idx).unwrap();
        if desc.first() != Some(&u16::from(b'L')) {
            return Err(Error::verify(
                "E1051",
                "class_def type must be a class descriptor",
            ));
        }
        if class_positions.insert(cd.class_idx, i).is_some() {
            return Err(Error::verify("E1052", "duplicate class_def for class type"));
        }
        let allowed = ACC_PUBLIC
            | ACC_FINAL
            | 0x20
            | ACC_INTERFACE
            | ACC_ABSTRACT
            | ACC_SYNTHETIC
            | ACC_ANNOTATION
            | ACC_ENUM;
        if cd.access_flags & !allowed != 0 {
            return Err(Error::verify("E1053", "class_def unsupported access flags"));
        }
        if cd.access_flags & ACC_INTERFACE != 0 && cd.access_flags & ACC_ABSTRACT == 0 {
            return Err(Error::verify("E1054", "interface must have ACC_ABSTRACT"));
        }
        if cd.access_flags & ACC_ANNOTATION != 0 && cd.access_flags & ACC_INTERFACE == 0 {
            return Err(Error::verify("E1055", "annotation must have ACC_INTERFACE"));
        }
        if cd.superclass_idx != NO_INDEX {
            if cd.superclass_idx >= tc
                || dex.type_descriptor(cd.superclass_idx).unwrap().first() != Some(&u16::from(b'L'))
            {
                return Err(Error::verify(
                    "E1056",
                    "superclass_idx must reference class type",
                ));
            }
        } else {
            let object_desc: Vec<u16> = b"Ljava/lang/Object;"
                .iter()
                .map(|&b| u16::from(b))
                .collect();
            if desc != object_desc {
                return Err(Error::verify(
                    "E1057",
                    "only java.lang.Object may have NO_INDEX superclass",
                ));
            }
        }
        if cd.source_file_idx != NO_INDEX && cd.source_file_idx >= sc {
            return Err(Error::verify("E1058", "source_file_idx out of bounds"));
        }
        for &it in &read_type_list(dex.bytes, cd.interfaces_off, dex.type_ids.len())? {
            if dex.type_descriptor(u32::from(it)).unwrap().first() != Some(&u16::from(b'L')) {
                return Err(Error::verify("E1059", "interface must be class descriptor"));
            }
        }
        if cd.annotations_off != 0
            && (cd.annotations_off < dex.header.data_off
                || cd.annotations_off >= dex.header.data_off + dex.header.data_size
                || cd.annotations_off % 4 != 0)
        {
            return Err(Error::verify("E1060", "annotations_off invalid"));
        }
        if cd.static_values_off != 0
            && (cd.static_values_off < dex.header.data_off
                || cd.static_values_off >= dex.header.data_off + dex.header.data_size)
        {
            return Err(Error::verify(
                "E1060",
                "static_values_off outside data section",
            ));
        }
    }
    for (i, cd) in dex.class_defs.iter().enumerate() {
        if cd.superclass_idx != NO_INDEX {
            if let Some(&sp) = class_positions.get(&cd.superclass_idx) {
                if sp >= i {
                    return Err(Error::verify(
                        "E1061",
                        "superclass must appear before subclass",
                    ));
                }
            }
        }
        for &it in &read_type_list(dex.bytes, cd.interfaces_off, dex.type_ids.len())? {
            if let Some(&ip) = class_positions.get(&u32::from(it)) {
                if ip >= i {
                    return Err(Error::verify(
                        "E1062",
                        "interface must appear before referring class",
                    ));
                }
            }
        }
    }

    let mut all_code_offsets = HashSet::new();
    let mut debug_regs = HashMap::new();
    for (_, methods) in dex.check_all_class_methods()? {
        for m in &methods {
            let mid = dex.method_ids[m.method_idx as usize];
            let name_units = &dex.strings[mid.name_idx as usize];
            let is_init = name_units.as_slice() == [60, 105, 110, 105, 116, 62];
            let is_clinit = name_units.as_slice() == [60, 99, 108, 105, 110, 105, 116, 62];
            let flags = m.access_flags;
            let allowed = ACC_PUBLIC
                | ACC_PRIVATE
                | ACC_PROTECTED
                | ACC_STATIC
                | ACC_FINAL
                | ACC_SYNCHRONIZED
                | ACC_BRIDGE
                | ACC_VARARGS
                | ACC_NATIVE
                | ACC_ABSTRACT
                | ACC_STRICT
                | ACC_SYNTHETIC
                | ACC_CONSTRUCTOR
                | ACC_DECLARED_SYNCHRONIZED;
            if flags & !allowed != 0 {
                return Err(Error::verify("E1063", "method unknown access flags"));
            }
            let vis = flags & (ACC_PUBLIC | ACC_PRIVATE | ACC_PROTECTED);
            if vis != 0 && (vis & (vis - 1)) != 0 {
                return Err(Error::verify("E1064", "method multiple visibility flags"));
            }
            if flags & ACC_ABSTRACT != 0
                && flags & (ACC_STATIC | ACC_PRIVATE | ACC_FINAL | ACC_NATIVE) != 0
            {
                return Err(Error::verify("E1065", "abstract method incompatible flags"));
            }
            if is_init && flags & ACC_CONSTRUCTOR == 0 {
                return Err(Error::verify("E1066", "<init> must have ACC_CONSTRUCTOR"));
            }
            if flags & ACC_CONSTRUCTOR != 0 && !is_init && !is_clinit {
                return Err(Error::verify(
                    "E1067",
                    "ACC_CONSTRUCTOR only on <init>/<clinit>",
                ));
            }
            let no_code = flags & (ACC_ABSTRACT | ACC_NATIVE) != 0;
            if no_code && m.code_off != 0 {
                return Err(Error::verify(
                    "E1068",
                    "abstract/native method must have code_off 0",
                ));
            }
            if !no_code && m.code_off == 0 {
                return Err(Error::verify("E1069", "concrete method must have code_off"));
            }
            if flags & ACC_STATIC != 0 && !m.direct {
                return Err(Error::verify("E1070", "static method in virtual_methods"));
            }
            if flags & ACC_PRIVATE != 0 && !m.direct {
                return Err(Error::verify("E1070", "private method in virtual_methods"));
            }
            if !m.direct && flags & ACC_CONSTRUCTOR != 0 {
                return Err(Error::verify("E1070", "constructor in virtual_methods"));
            }
            if m.code_off == 0 {
                continue;
            }
            let off = m.code_off as usize;
            if off % 4 != 0
                || off < dex.header.data_off as usize
                || off >= (dex.header.data_off + dex.header.data_size) as usize
            {
                return Err(Error::verify(
                    "E1071",
                    "code_off must be aligned inside data section",
                ));
            }
            all_code_offsets.insert(off);
            let code = CodeItem::read(dex.bytes, off)?;
            if code.debug_info_off != 0 {
                debug_regs.insert(code.debug_info_off, code.registers_size);
            }
            let dbg = if code.debug_info_off != 0 {
                if code.debug_info_off < dex.header.data_off
                    || code.debug_info_off >= dex.header.data_off + dex.header.data_size
                {
                    return Err(Error::verify(
                        "E1075",
                        "debug_info_off outside data section",
                    ));
                }
                Some(read_debug_info(
                    dex.bytes,
                    code.debug_info_off,
                    code.registers_size,
                )?)
            } else {
                None
            };
            verify_code_item_rules(
                dex,
                m.method_idx,
                flags,
                &code,
                dbg.as_ref(),
                options.deny_runtime_bugs,
            )?;
        }
    }
    verify_map_item_traversal(dex.bytes, &dex.map, &all_code_offsets, &debug_regs)?;
    Ok(())
}

pub(crate) fn verify_code_item_rules(
    dex: &DexFile<'_>,
    method_idx: u32,
    flags: u32,
    code: &CodeItem,
    dbg: Option<&crate::debug::DebugProgram>,
    deny_runtime_bugs: bool,
) -> Result<()> {
    let sc = dex.strings.len() as u32;
    let tc = dex.type_ids.len() as u32;
    let mid = dex
        .method_ids
        .get(method_idx as usize)
        .ok_or_else(|| Error::verify("E1074", "method_idx out of bounds"))?;
    let call_site_count = map_pool_size(&dex.map, 0x0007);
    let method_handle_count = map_pool_size(&dex.map, 0x0008);
    if code.ins_size > code.registers_size {
        return Err(Error::verify(
            "E1072",
            "code_item ins_size > registers_size",
        ));
    }
    if !code.tries.is_empty() && code.padding_unit != 0 {
        return Err(Error::verify(
            "E1073",
            "code_item alignment padding must be zero",
        ));
    }
    let params = dex.proto_param_types(mid.proto_idx)?;
    let mut expected_ins: u32 = if flags & ACC_STATIC != 0 { 0 } else { 1 };
    expected_ins += params
        .iter()
        .map(|&pt| type_word_width(dex.type_descriptor(u32::from(pt)).unwrap()))
        .sum::<u32>();
    if u32::from(code.ins_size) != expected_ins {
        return Err(Error::verify(
            "E1074",
            "method ins_size disagrees with signature",
        ));
    }

    let ir = MethodIr::parse(code, |idx| (idx as usize) < dex.type_ids.len())?;
    ir.reachable_set(code)?;
    validate_instruction_pools(dex, code, &ir, call_site_count, method_handle_count)?;
    validate_result_and_exception_ops(dex, code, &ir)?;
    if let Some(dbg) = dbg {
        if dbg.param_names.len() != params.len() {
            return Err(Error::verify(
                "E1076",
                "debug_info parameter count mismatch",
            ));
        }
        for &p in &dbg.param_names {
            if p != NO_INDEX && p >= sc {
                return Err(Error::verify(
                    "E1077",
                    "debug param name index out of bounds",
                ));
            }
        }
        for ev in &dbg.events {
            match ev {
                DebugEvent::Position { source_file, .. } => {
                    if *source_file != NO_INDEX && *source_file >= sc {
                        return Err(Error::verify("E1078", "debug file index out of bounds"));
                    }
                }
                DebugEvent::StartLocal {
                    name_idx,
                    type_idx,
                    sig_idx,
                    ..
                } => {
                    if (*name_idx != NO_INDEX && *name_idx >= sc)
                        || (*sig_idx != NO_INDEX && *sig_idx >= sc)
                        || (*type_idx != NO_INDEX && *type_idx >= tc)
                    {
                        return Err(Error::verify("E1079", "debug local index out of bounds"));
                    }
                }
                DebugEvent::EndLocal { .. } | DebugEvent::RestartLocal { .. } => {}
            }
        }
    }
    if deny_runtime_bugs {
        check_runtime_bugs(code, &ir, method_idx)?;
    }
    Ok(())
}

fn verify_map_item_traversal(
    bytes: &[u8],
    map: &[MapItem],
    code_offsets: &HashSet<usize>,
    debug_regs: &HashMap<u32, u16>,
) -> Result<()> {
    let align4 = |v: usize| (v + 3) & !3;
    for (mi, m) in map.iter().enumerate() {
        let next_entry = map.get(mi + 1);
        match m.kind {
            TYPE_CODE_ITEM => {
                let mut pos = m.offset as usize;
                for _ in 0..m.size {
                    if !code_offsets.contains(&pos) {
                        return Err(Error::verify(
                            "E1090",
                            format!("map_list code_item walk expected item at {pos:#x}"),
                        ));
                    }
                    let code = CodeItem::read(bytes, pos)?;
                    pos = align4(pos + code.byte_len);
                }
                if let Some(next) = next_entry {
                    check_group_gap(
                        bytes,
                        pos,
                        next.offset as usize,
                        is_align4_map_kind(next.kind),
                    )?;
                }
            }
            TYPE_DEBUG_INFO => {
                let mut pos = m.offset as usize;
                for _ in 0..m.size {
                    let regs = debug_regs.get(&(pos as u32)).copied().ok_or_else(|| {
                        Error::verify("E1091", "map_list debug_info not referenced")
                    })?;
                    let d = read_debug_info(bytes, pos as u32, regs)?;
                    pos += d.byte_len;
                }
                if let Some(next) = next_entry {
                    check_group_gap(
                        bytes,
                        pos,
                        next.offset as usize,
                        is_align4_map_kind(next.kind),
                    )?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_align4_map_kind(kind: u16) -> bool {
    matches!(kind, 0x0000..=0x0008 | TYPE_MAP_LIST | 0x1001..=0x1003 | TYPE_CODE_ITEM | 0x2006)
}

fn check_group_gap(bytes: &[u8], pos: usize, next: usize, next_align4: bool) -> Result<()> {
    let aligned = if next_align4 { (pos + 3) & !3 } else { pos };
    if aligned != next
        || next > bytes.len()
        || bytes
            .get(pos..aligned)
            .map(|s| s.iter().any(|&b| b != 0))
            .unwrap_or(true)
    {
        return Err(Error::verify(
            "E1092",
            "data group end is non-contiguous with next map item",
        ));
    }
    Ok(())
}

fn map_pool_size(map: &[MapItem], kind: u16) -> u32 {
    map.iter()
        .find(|m| m.kind == kind)
        .map(|m| m.size)
        .unwrap_or(0)
}
fn pool_index_u32(u: &[u16]) -> u32 {
    u32::from(u[1]) | (u32::from(u[2]) << 16)
}

fn validate_instruction_pools(
    dex: &DexFile<'_>,
    code: &CodeItem,
    ir: &MethodIr,
    call_site_count: u32,
    method_handle_count: u32,
) -> Result<()> {
    let sc = dex.strings.len() as u32;
    let tc = dex.type_ids.len() as u32;
    let pc = dex.proto_ids.len() as u32;
    let fc = dex.field_ids.len() as u32;
    let mc = dex.method_ids.len() as u32;
    for node in &ir.nodes {
        let Some(u) = node.as_raw() else { continue };
        let op = (u[0] & 0xff) as u8;
        let fail = |kind: &str, idx: u32, limit: u32| {
            Error::verify(
                "E1080",
                format!(
                    "at {:#x}: {kind} pool index {idx} >= count {limit}",
                    node.old_addr
                ),
            )
        };
        match op {
            0x1a => {
                let idx = u32::from(u[1]);
                if idx >= sc {
                    return Err(fail("string", idx, sc));
                }
            }
            0x1b => {
                let idx = pool_index_u32(u);
                if idx >= sc {
                    return Err(fail("string", idx, sc));
                }
            }
            0x1c | 0x1f | 0x22 => {
                let idx = u32::from(u[1]);
                if idx >= tc {
                    return Err(fail("type", idx, tc));
                }
                if op == 0x22 && dex.type_descriptor(idx).unwrap().first() != Some(&u16::from(b'L'))
                {
                    return Err(Error::verify(
                        "E1081",
                        "new-instance type must be non-array class",
                    ));
                }
            }
            0x20 | 0x23 => {
                let idx = u32::from(u[1]);
                if idx >= tc {
                    return Err(fail("type", idx, tc));
                }
                if op == 0x23 && dex.type_descriptor(idx).unwrap().first() != Some(&u16::from(b'['))
                {
                    return Err(Error::verify(
                        "E1081",
                        "new-array type must be array",
                    ));
                }
            }
            0x24 | 0x25 => {
                let idx = u32::from(u[1]);
                if idx >= tc {
                    return Err(fail("type", idx, tc));
                }
                let desc = dex.type_descriptor(idx).unwrap();
                if desc.first() != Some(&u16::from(b'['))
                    || desc
                        .get(1)
                        .is_some_and(|&c| c == u16::from(b'J') || c == u16::from(b'D'))
                {
                    return Err(Error::verify(
                        "E1081",
                        "filled-new-array requires single-word element array",
                    ));
                }
            }
            0x52..=0x6d => {
                let idx = u32::from(u[1]);
                if idx >= fc {
                    return Err(fail("field", idx, fc));
                }
            }
            0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => {
                let idx = u32::from(u[1]);
                if idx >= mc {
                    return Err(fail("method", idx, mc));
                }
                if matches!(op, 0xfa | 0xfb) && u.len() >= 4 && u32::from(u[3]) >= pc {
                    return Err(fail("proto", u32::from(u[3]), pc));
                }
            }
            0xfc | 0xfd => {
                let idx = u32::from(u[1]);
                if idx >= call_site_count {
                    return Err(fail("call_site", idx, call_site_count));
                }
            }
            0xfe => {
                let idx = u32::from(u[1]);
                if idx >= method_handle_count {
                    return Err(fail("method_handle", idx, method_handle_count));
                }
            }
            0xff => {
                let idx = u32::from(u[1]);
                if idx >= pc {
                    return Err(fail("proto", idx, pc));
                }
            }
            _ => {}
        }
    }

    let mut max_out_words = 0u32;
    for node in &ir.nodes {
        if let NodeKind::Raw(u) = &node.kind {
            let op = (u[0] & 0xff) as u8;
            if matches!(op, 0x6e..=0x72 | 0xfa | 0xfc) {
                max_out_words = max_out_words.max(u32::from((u[0] >> 12) & 0xf));
            } else if matches!(op, 0x74..=0x78 | 0xfb | 0xfd) {
                max_out_words = max_out_words.max(u32::from((u[0] >> 8) & 0xff));
            }
        }
    }
    if max_out_words > u32::from(code.outs_size) {
        return Err(Error::verify(
            "E1082",
            "invoke word count exceeds outs_size",
        ));
    }
    Ok(())
}

fn validate_result_and_exception_ops(
    dex: &DexFile<'_>,
    code: &CodeItem,
    ir: &MethodIr,
) -> Result<()> {
    let mut handler_targets = HashSet::new();
    for h in &code.handlers {
        for &(_, a) in &h.typed {
            handler_targets.insert(a);
        }
        if let Some(a) = h.catch_all {
            handler_targets.insert(a);
        }
    }
    let is_invoke_or_filled =
        |op: u8| matches!(op, 0x24 | 0x25 | 0x6e..=0x72 | 0x74..=0x78 | 0xfa..=0xfd);
    for (i, node) in ir.nodes.iter().enumerate() {
        let Some(u) = node.as_raw() else { continue };
        let op = (u[0] & 0xff) as u8;
        if op == 0x0d && !handler_targets.contains(&node.old_addr) {
            return Err(Error::verify(
                "E1083",
                "move-exception is not at an exception handler entry address",
            ));
        }
        if (0x0a..=0x0c).contains(&op) {
            let prev_u = i
                .checked_sub(1)
                .and_then(|p| ir.nodes.get(p))
                .and_then(|n| n.as_raw());
            let Some(prev) = prev_u else {
                return Err(Error::verify(
                    "E1084",
                    "move-result does not immediately follow result-producing instruction",
                ));
            };
            let pop = (prev[0] & 0xff) as u8;
            if !is_invoke_or_filled(pop) {
                return Err(Error::verify(
                    "E1084",
                    "move-result follows non-result-producing opcode",
                ));
            }
            if matches!(pop, 0x24 | 0x25) {
                if op != 0x0c {
                    return Err(Error::verify(
                        "E1085",
                        "filled-new-array requires move-result-object",
                    ));
                }
                continue;
            }
            if matches!(pop, 0xfc | 0xfd) {
                continue;
            }
            let proto_idx = if matches!(pop, 0xfa | 0xfb) {
                prev[3]
            } else {
                dex.method_ids[u32::from(prev[1]) as usize].proto_idx
            };
            let ret = dex
                .type_descriptor(dex.proto_ids[usize::from(proto_idx)].return_type_idx)
                .unwrap();
            let wide = is_wide_desc(ret);
            let obj = ret
                .first()
                .is_some_and(|&c| c == u16::from(b'L') || c == u16::from(b'['));
            let ok = match op {
                0x0a => !wide && ret != [u16::from(b'V')],
                0x0b => wide,
                0x0c => obj,
                _ => false,
            };
            if !ok {
                return Err(Error::verify(
                    "E1085",
                    "move-result kind incompatible with return descriptor",
                ));
            }
        }
    }
    Ok(())
}
