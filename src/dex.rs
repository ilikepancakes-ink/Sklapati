// SPDX-License-Identifier: GPL-3.0-only

use crate::error::{Error, Result};
use crate::mutf8::{decode_mutf8, utf16_to_lossy};
use std::collections::HashMap;

pub const NO_INDEX: u32 = u32::MAX;

pub const ACC_PUBLIC: u32 = 0x0001;
pub const ACC_PRIVATE: u32 = 0x0002;
pub const ACC_PROTECTED: u32 = 0x0004;
pub const ACC_STATIC: u32 = 0x0008;
pub const ACC_FINAL: u32 = 0x0010;
pub const ACC_SYNCHRONIZED: u32 = 0x0020;
pub const ACC_VOLATILE: u32 = 0x0040;
pub const ACC_BRIDGE: u32 = 0x0040;
pub const ACC_TRANSIENT: u32 = 0x0080;
pub const ACC_VARARGS: u32 = 0x0080;
pub const ACC_NATIVE: u32 = 0x0100;
pub const ACC_INTERFACE: u32 = 0x0200;
pub const ACC_ABSTRACT: u32 = 0x0400;
pub const ACC_STRICT: u32 = 0x0800;
pub const ACC_SYNTHETIC: u32 = 0x1000;
pub const ACC_ANNOTATION: u32 = 0x2000;
pub const ACC_ENUM: u32 = 0x4000;
pub const ACC_CONSTRUCTOR: u32 = 0x10000;
pub const ACC_DECLARED_SYNCHRONIZED: u32 = 0x20000;

pub const TYPE_MAP_LIST: u16 = 0x1000;
pub const TYPE_CODE_ITEM: u16 = 0x2001;
pub const TYPE_DEBUG_INFO: u16 = 0x2003;

#[derive(Debug, Clone, Copy, Default)]
pub struct Cursor<'a> {
    pub bytes: &'a [u8],
    pub pos: usize,
    pub base: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8], base: usize) -> Self {
        Self {
            bytes,
            pos: 0,
            base,
        }
    }

    pub fn abs(&self) -> usize {
        self.base + self.pos
    }
    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub fn u8(&mut self) -> Result<u8> {
        if self.remaining() < 1 {
            return Err(Error::format(
                self.abs(),
                "unexpected end of data reading u8",
            ));
        }
        let v = self.bytes[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn u16(&mut self) -> Result<u16> {
        if self.remaining() < 2 {
            return Err(Error::format(
                self.abs(),
                "unexpected end of data reading u16",
            ));
        }
        let v = u16::from_le_bytes([self.bytes[self.pos], self.bytes[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    pub fn u32(&mut self) -> Result<u32> {
        if self.remaining() < 4 {
            return Err(Error::format(
                self.abs(),
                "unexpected end of data reading u32",
            ));
        }
        let v = u32::from_le_bytes([
            self.bytes[self.pos],
            self.bytes[self.pos + 1],
            self.bytes[self.pos + 2],
            self.bytes[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    pub fn i32(&mut self) -> Result<i32> {
        Ok(self.u32()? as i32)
    }
    pub fn uleb(&mut self) -> Result<u32> {
        read_uleb(self.bytes, &mut self.pos, self.base)
    }

    pub fn uleb_p1(&mut self) -> Result<u32> {
        let raw = self.uleb()?;
        if raw == 0 {
            Ok(NO_INDEX)
        } else {
            Ok(raw - 1)
        }
    }

    pub fn sleb(&mut self) -> Result<i32> {
        read_sleb(self.bytes, &mut self.pos, self.base)
    }
}

pub fn read_uleb(bytes: &[u8], pos: &mut usize, base: usize) -> Result<u32> {
    let start = *pos;
    let mut value: u32 = 0;
    for i in 0..5 {
        if *pos >= bytes.len() {
            return Err(Error::format(base + *pos, "truncated uleb128"));
        }
        let b = bytes[*pos];
        *pos += 1;
        if i == 4 && (b & 0xf0 != 0 || (b & 0x80) != 0) {
            return Err(Error::format(
                base + start,
                "uleb128 overflow or exceeds 5 bytes",
            ));
        }
        value |= u32::from(b & 0x7f) << (7 * i);
        if (b & 0x80) == 0 {
            let mut canonical = Vec::with_capacity(5);
            write_uleb(value, &mut canonical);
            if bytes.get(start..*pos) != Some(canonical.as_slice()) {
                return Err(Error::format(
                    base + start,
                    "non-canonical overlong uleb128",
                ));
            }
            return Ok(value);
        }
    }
    Err(Error::format(base + start, "unterminated uleb128"))
}

pub fn read_sleb(bytes: &[u8], pos: &mut usize, base: usize) -> Result<i32> {
    let start = *pos;
    let mut result: i64 = 0;
    let mut shift = 0;
    for _ in 0..5 {
        if *pos >= bytes.len() {
            return Err(Error::format(base + *pos, "truncated sleb128"));
        }
        let b = bytes[*pos];
        *pos += 1;
        result |= i64::from(b & 0x7f) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if (b & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            let value = i32::try_from(result)
                .map_err(|_| Error::format(base + start, "sleb128 exceeds i32"))?;
            let mut canonical = Vec::with_capacity(5);
            write_sleb(value, &mut canonical);
            if bytes.get(start..*pos) != Some(canonical.as_slice()) {
                return Err(Error::format(
                    base + start,
                    "non-canonical overlong sleb128",
                ));
            }
            return Ok(value);
        }
    }
    Err(Error::format(base + start, "unterminated sleb128"))
}

pub fn write_uleb(mut value: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            b |= 0x80;
        }
        out.push(b);
        if value == 0 {
            break;
        }
    }
}

pub fn write_sleb(mut value: i32, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

#[derive(Debug, Clone)]
pub struct Header {
    pub file_size: u32,
    pub header_size: u32,
    pub endian_tag: u32,
    pub link_size: u32,
    pub link_off: u32,
    pub map_off: u32,
    pub string_ids_size: u32,
    pub string_ids_off: u32,
    pub type_ids_size: u32,
    pub type_ids_off: u32,
    pub proto_ids_size: u32,
    pub proto_ids_off: u32,
    pub field_ids_size: u32,
    pub field_ids_off: u32,
    pub method_ids_size: u32,
    pub method_ids_off: u32,
    pub class_defs_size: u32,
    pub class_defs_off: u32,
    pub data_size: u32,
    pub data_off: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapItem {
    pub kind: u16,
    pub size: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct TypeId {
    pub descriptor_idx: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ProtoId {
    pub shorty_idx: u32,
    pub return_type_idx: u32,
    pub parameters_off: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct FieldId {
    pub class_idx: u16,
    pub type_idx: u16,
    pub name_idx: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct MethodId {
    pub class_idx: u16,
    pub proto_idx: u16,
    pub name_idx: u32,
}

#[derive(Debug, Clone)]
pub struct ClassDef {
    pub class_idx: u32,
    pub access_flags: u32,
    pub superclass_idx: u32,
    pub interfaces_off: u32,
    pub source_file_idx: u32,
    pub annotations_off: u32,
    pub class_data_off: u32,
    pub static_values_off: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct EncodedMethod {
    pub method_idx: u32,
    pub access_flags: u32,
    pub code_off: u32,
    pub direct: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct TryItem {
    pub start_addr: u32,
    pub insn_count: u16,
    pub handler_off: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchHandler {
    pub typed: Vec<(u32, u32)>,
    pub catch_all: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct CodeItem {
    pub code_off: usize,
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub debug_info_off: u32,
    pub insns: Vec<u16>,
    pub tries: Vec<TryItem>,
    pub handlers: Vec<CatchHandler>,
    pub handler_offsets: Vec<usize>,
    pub byte_len: usize,
    pub padding_unit: u16,
}

impl CodeItem {
    pub fn read(bytes: &[u8], code_off: usize) -> Result<Self> {
        let mut c = Cursor::new(
            bytes
                .get(code_off..)
                .ok_or_else(|| Error::format(code_off, "code_off outside file"))?,
            code_off,
        );
        let registers_size = c.u16()?;
        let ins_size = c.u16()?;
        let outs_size = c.u16()?;
        let tries_size = c.u16()?;
        let debug_info_off = c.u32()?;
        let insns_size = c.u32()?;
        if usize::try_from(insns_size).unwrap_or(usize::MAX) > bytes.len() / 2 {
            return Err(Error::format(
                code_off + 12,
                "insns_size exceeds file capacity",
            ));
        }
        let mut insns = Vec::with_capacity(insns_size as usize);
        for _ in 0..insns_size {
            insns.push(c.u16()?);
        }
        let mut padding_unit = 0;
        let mut tries = Vec::new();
        let mut handlers = Vec::new();
        let mut handler_offsets = Vec::new();
        if tries_size > 0 {
            if insns_size & 1 != 0 {
                padding_unit = c.u16()?;
            }
            for _ in 0..tries_size {
                tries.push(TryItem {
                    start_addr: c.u32()?,
                    insn_count: c.u16()?,
                    handler_off: c.u16()?,
                });
            }
            let list_start = c.pos;
            let handlers_size = c.uleb()? as usize;
            if handlers_size > c.remaining() {
                return Err(Error::format(
                    c.abs(),
                    "encoded_catch_handler_list size exceeds remaining bytes",
                ));
            }
            handlers.reserve(handlers_size);
            for _ in 0..handlers_size {
                handler_offsets.push(c.pos - list_start);
                let raw_size = i64::from(c.sleb()?);
                let typed_count = raw_size.unsigned_abs();
                if typed_count > c.remaining() as u64 {
                    return Err(Error::format(
                        c.abs(),
                        "catch handler type count exceeds remaining bytes",
                    ));
                }
                let mut typed = Vec::with_capacity(typed_count as usize);
                for _ in 0..typed_count {
                    typed.push((c.uleb()?, c.uleb()?));
                }
                let catch_all = if raw_size <= 0 { Some(c.uleb()?) } else { None };
                handlers.push(CatchHandler { typed, catch_all });
            }
        }
        let byte_len = c.pos;
        Ok(Self {
            code_off,
            registers_size,
            ins_size,
            outs_size,
            debug_info_off,
            insns,
            tries,
            handlers,
            handler_offsets,
            byte_len,
            padding_unit,
        })
    }

    pub fn insns_size(&self) -> u32 {
        self.insns.len() as u32
    }
}

pub fn read_type_list(bytes: &[u8], off: u32, type_count: usize) -> Result<Vec<u16>> {
    if off == 0 {
        return Ok(Vec::new());
    }
    let start = off as usize;
    let mut c = Cursor::new(
        bytes
            .get(start..)
            .ok_or_else(|| Error::format(start, "type_list offset outside file"))?,
        start,
    );
    let size = c.u32()? as usize;
    if size > c.remaining() / 2 {
        return Err(Error::format(
            c.abs(),
            "type_list size exceeds remaining bytes",
        ));
    }
    let mut out = Vec::with_capacity(size);
    for _ in 0..size {
        let idx = c.u16()?;
        if usize::from(idx) >= type_count {
            return Err(Error::format(
                c.abs() - 2,
                format!("type_list type_idx {idx} out of bounds"),
            ));
        }
        out.push(idx);
    }
    Ok(out)
}

pub fn read_class_methods(
    bytes: &[u8],
    class_data_off: u32,
    method_count: usize,
    field_count: usize,
) -> Result<Vec<EncodedMethod>> {
    if class_data_off == 0 {
        return Ok(Vec::new());
    }
    let start = class_data_off as usize;
    let mut c = Cursor::new(
        bytes
            .get(start..)
            .ok_or_else(|| Error::format(start, "class_data_off outside file"))?,
        start,
    );
    let static_fields = c.uleb()? as usize;
    let instance_fields = c.uleb()? as usize;
    let direct_methods = c.uleb()? as usize;
    let virtual_methods = c.uleb()? as usize;
    let total_fields = static_fields
        .checked_add(instance_fields)
        .ok_or_else(|| Error::format(start, "field count overflow"))?;
    let total_methods = direct_methods
        .checked_add(virtual_methods)
        .ok_or_else(|| Error::format(start, "method count overflow"))?;
    if total_fields > field_count || total_methods > method_count {
        return Err(Error::format(
            start,
            "class_data member counts exceed pool sizes",
        ));
    }

    // Each sub-list restarts its delta accumulator at zero.
    for (count, is_static) in [(static_fields, true), (instance_fields, false)] {
        let mut idx = 0u32;
        for i in 0..count {
            let diff = c.uleb()?;
            if i > 0 && diff == 0 {
                return Err(Error::format(
                    c.abs(),
                    "duplicate field_idx in class_data list",
                ));
            }
            idx = idx
                .checked_add(diff)
                .ok_or_else(|| Error::format(c.abs(), "field_idx overflow"))?;
            if idx as usize >= field_count {
                return Err(Error::format(
                    c.abs(),
                    format!("field_idx {idx} out of bounds"),
                ));
            }
            let flags = c.uleb()?;
            let allowed = ACC_PUBLIC
                | ACC_PRIVATE
                | ACC_PROTECTED
                | ACC_STATIC
                | ACC_FINAL
                | ACC_VOLATILE
                | ACC_TRANSIENT
                | ACC_SYNTHETIC
                | ACC_ENUM;
            if flags & !allowed != 0 {
                return Err(Error::format(
                    c.abs(),
                    format!("field has unsupported access flags {flags:#x}"),
                ));
            }
            let vis = flags & (ACC_PUBLIC | ACC_PRIVATE | ACC_PROTECTED);
            if vis != 0 && (vis & (vis - 1)) != 0 {
                return Err(Error::format(
                    c.abs(),
                    "field has multiple visibility flags",
                ));
            }
            if (flags & ACC_STATIC != 0) != is_static {
                return Err(Error::format(
                    c.abs(),
                    "field ACC_STATIC disagrees with static_fields/instance_fields section",
                ));
            }
        }
    }

    let mut out = Vec::with_capacity(total_methods);
    for (count, direct) in [(direct_methods, true), (virtual_methods, false)] {
        let mut idx = 0u32;
        for i in 0..count {
            let diff = c.uleb()?;
            if i > 0 && diff == 0 {
                return Err(Error::format(
                    c.abs(),
                    "duplicate method_idx in class_data list",
                ));
            }
            idx = idx
                .checked_add(diff)
                .ok_or_else(|| Error::format(c.abs(), "method_idx overflow"))?;
            if idx as usize >= method_count {
                return Err(Error::format(
                    c.abs(),
                    format!("method_idx {idx} out of bounds"),
                ));
            }
            out.push(EncodedMethod {
                method_idx: idx,
                access_flags: c.uleb()?,
                code_off: c.uleb()?,
                direct,
            });
        }
    }
    Ok(out)
}

#[derive(Debug)]
pub struct DexFile<'a> {
    pub bytes: &'a [u8],
    pub version: u32,
    pub header: Header,
    pub map: Vec<MapItem>,
    pub string_offsets: Vec<u32>,
    pub strings: Vec<Vec<u16>>,
    pub type_ids: Vec<TypeId>,
    pub proto_ids: Vec<ProtoId>,
    pub field_ids: Vec<FieldId>,
    pub method_ids: Vec<MethodId>,
    pub class_defs: Vec<ClassDef>,
}

impl<'a> DexFile<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 112 {
            return Err(Error::format(0, "file shorter than DEX header (112 bytes)"));
        }
        if &bytes[0..4] != b"dex\n" {
            return Err(Error::format(0, "bad DEX magic prefix (expected `dex\\n`)"));
        }
        if bytes[7] != 0 {
            return Err(Error::format(7, "DEX magic version must be NUL-terminated"));
        }
        if !bytes[4].is_ascii_digit() || !bytes[5].is_ascii_digit() || !bytes[6].is_ascii_digit() {
            return Err(Error::format(
                4,
                "DEX magic version must contain three ASCII digits",
            ));
        }
        let version = u32::from(bytes[4] - b'0') * 100
            + u32::from(bytes[5] - b'0') * 10
            + u32::from(bytes[6] - b'0');
        if !matches!(version, 35 | 37 | 38 | 39 | 40 | 41) {
            return Err(Error::format(
                4,
                format!("unsupported DEX version {version:03}"),
            ));
        }
        let u32at = |off: usize| {
            u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
        };
        let header = Header {
            file_size: u32at(32),
            header_size: u32at(36),
            endian_tag: u32at(40),
            link_size: u32at(44),
            link_off: u32at(48),
            map_off: u32at(52),
            string_ids_size: u32at(56),
            string_ids_off: u32at(60),
            type_ids_size: u32at(64),
            type_ids_off: u32at(68),
            proto_ids_size: u32at(72),
            proto_ids_off: u32at(76),
            field_ids_size: u32at(80),
            field_ids_off: u32at(84),
            method_ids_size: u32at(88),
            method_ids_off: u32at(92),
            class_defs_size: u32at(96),
            class_defs_off: u32at(100),
            data_size: u32at(104),
            data_off: u32at(108),
        };
        if header.file_size as usize != bytes.len() {
            return Err(Error::format(
                32,
                "header file_size does not match actual file length",
            ));
        }
        if header.header_size != 112 {
            return Err(Error::format(36, "header_size must be 112"));
        }
        if header.endian_tag != 0x12345678 {
            return Err(Error::format(
                40,
                "unsupported endian_tag (reverse endian not supported)",
            ));
        }
        check_section(
            bytes,
            "string_ids",
            header.string_ids_off,
            header.string_ids_size,
            4,
        )?;
        check_section(
            bytes,
            "type_ids",
            header.type_ids_off,
            header.type_ids_size,
            4,
        )?;
        check_section(
            bytes,
            "proto_ids",
            header.proto_ids_off,
            header.proto_ids_size,
            12,
        )?;
        check_section(
            bytes,
            "field_ids",
            header.field_ids_off,
            header.field_ids_size,
            8,
        )?;
        check_section(
            bytes,
            "method_ids",
            header.method_ids_off,
            header.method_ids_size,
            8,
        )?;
        check_section(
            bytes,
            "class_defs",
            header.class_defs_off,
            header.class_defs_size,
            32,
        )?;
        if header.data_size == 0 {
            if header.data_off != 0 {
                return Err(Error::format(108, "data_off must be 0 when data_size is 0"));
            }
        } else {
            let end = u64::from(header.data_off) + u64::from(header.data_size);
            if header.data_off % 4 != 0
                || header.data_off < header.header_size
                || end > bytes.len() as u64
            {
                return Err(Error::format(
                    104,
                    "data section alignment or range is invalid",
                ));
            }
        }

        let mut map = Vec::new();
        if header.map_off != 0 {
            if header.map_off % 4 != 0 {
                return Err(Error::format(
                    header.map_off as usize,
                    "map_off must be 4-byte aligned",
                ));
            }
            let map_slice = bytes
                .get(header.map_off as usize..)
                .ok_or_else(|| Error::format(header.map_off as usize, "map_off outside file"))?;
            let mut mc = Cursor::new(map_slice, header.map_off as usize);
            let count = mc.u32()? as usize;
            if count > mc.remaining() / 12 {
                return Err(Error::format(
                    mc.abs(),
                    "map_list count exceeds available bytes",
                ));
            }
            let mut last_off = 0u32;
            for i in 0..count {
                let kind = mc.u16()?;
                let _unused = mc.u16()?;
                let size = mc.u32()?;
                let offset = mc.u32()?;
                if i > 0 && offset < last_off {
                    return Err(Error::format(
                        mc.abs() - 4,
                        "map_list entries are not ordered by offset",
                    ));
                }
                last_off = offset;
                map.push(MapItem { kind, size, offset });
            }
        }

        let string_count = header.string_ids_size as usize;
        let mut string_offsets = Vec::with_capacity(string_count);
        let mut strings = Vec::with_capacity(string_count);
        for i in 0..string_count {
            let off = u32at(header.string_ids_off as usize + i * 4);
            let start = off as usize;
            let slice = bytes
                .get(start..)
                .ok_or_else(|| Error::format(start, "string_data_off outside file"))?;
            let mut pos = 0usize;
            let declared_len = read_uleb(slice, &mut pos, start)?;
            let rest = &slice[pos..];
            let nul = rest
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| Error::format(start + pos, "unterminated string_data_item"))?;
            let units = decode_mutf8(&rest[..nul], start + pos)?;
            if units.len() as u32 != declared_len {
                return Err(Error::format(
                    start,
                    "string_data utf16_length does not match decoded length",
                ));
            }
            string_offsets.push(off);
            strings.push(units);
        }

        let mut type_ids = Vec::with_capacity(header.type_ids_size as usize);
        for i in 0..header.type_ids_size as usize {
            type_ids.push(TypeId {
                descriptor_idx: u32at(header.type_ids_off as usize + i * 4),
            });
        }
        let mut proto_ids = Vec::with_capacity(header.proto_ids_size as usize);
        for i in 0..header.proto_ids_size as usize {
            let off = header.proto_ids_off as usize + i * 12;
            proto_ids.push(ProtoId {
                shorty_idx: u32at(off),
                return_type_idx: u32at(off + 4),
                parameters_off: u32at(off + 8),
            });
        }
        let mut field_ids = Vec::with_capacity(header.field_ids_size as usize);
        for i in 0..header.field_ids_size as usize {
            let off = header.field_ids_off as usize + i * 8;
            field_ids.push(FieldId {
                class_idx: u16::from_le_bytes([bytes[off], bytes[off + 1]]),
                type_idx: u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]),
                name_idx: u32at(off + 4),
            });
        }
        let mut method_ids = Vec::with_capacity(header.method_ids_size as usize);
        for i in 0..header.method_ids_size as usize {
            let off = header.method_ids_off as usize + i * 8;
            method_ids.push(MethodId {
                class_idx: u16::from_le_bytes([bytes[off], bytes[off + 1]]),
                proto_idx: u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]),
                name_idx: u32at(off + 4),
            });
        }
        let mut class_defs = Vec::with_capacity(header.class_defs_size as usize);
        for i in 0..header.class_defs_size as usize {
            let off = header.class_defs_off as usize + i * 32;
            class_defs.push(ClassDef {
                class_idx: u32at(off),
                access_flags: u32at(off + 4),
                superclass_idx: u32at(off + 8),
                interfaces_off: u32at(off + 12),
                source_file_idx: u32at(off + 16),
                annotations_off: u32at(off + 20),
                class_data_off: u32at(off + 24),
                static_values_off: u32at(off + 28),
            });
        }

        Ok(Self {
            bytes,
            version,
            header,
            map,
            string_offsets,
            strings,
            type_ids,
            proto_ids,
            field_ids,
            method_ids,
            class_defs,
        })
    }

    pub fn string_lossy(&self, idx: u32) -> Option<String> {
        self.strings.get(idx as usize).map(|s| utf16_to_lossy(s))
    }

    pub fn type_descriptor(&self, idx: u32) -> Option<&[u16]> {
        let string_idx = self.type_ids.get(idx as usize)?.descriptor_idx;
        self.strings.get(string_idx as usize).map(Vec::as_slice)
    }

    pub fn proto_param_types(&self, proto_idx: u16) -> Result<Vec<u16>> {
        let proto = self
            .proto_ids
            .get(usize::from(proto_idx))
            .ok_or_else(|| Error::verify("E1104", "proto_idx out of bounds"))?;
        read_type_list(self.bytes, proto.parameters_off, self.type_ids.len())
    }

    pub fn check_all_class_methods(&self) -> Result<Vec<(usize, Vec<EncodedMethod>)>> {
        let mut out = Vec::with_capacity(self.class_defs.len());
        for (ci, cd) in self.class_defs.iter().enumerate() {
            out.push((
                ci,
                read_class_methods(
                    self.bytes,
                    cd.class_data_off,
                    self.method_ids.len(),
                    self.field_ids.len(),
                )?,
            ));
        }
        Ok(out)
    }

    pub fn code_item_cache(&self) -> Result<HashMap<usize, CodeItem>> {
        let mut map = HashMap::new();
        for (_, methods) in self.check_all_class_methods()? {
            for m in methods {
                if m.code_off != 0 {
                    let off = m.code_off as usize;
                    if let std::collections::hash_map::Entry::Vacant(e) = map.entry(off) {
                        e.insert(CodeItem::read(self.bytes, off)?);
                    }
                }
            }
        }
        Ok(map)
    }
}

fn check_section(bytes: &[u8], name: &str, off: u32, size: u32, item_size: u32) -> Result<()> {
    if size == 0 {
        if off != 0 {
            return Err(Error::format(
                0,
                format!("{name}_off must be 0 when {name}_size is 0"),
            ));
        }
        return Ok(());
    }
    if off % 4 != 0 {
        return Err(Error::format(
            0,
            format!("{name}_off must be 4-byte aligned"),
        ));
    }
    if u64::from(off) + u64::from(size) * u64::from(item_size) > bytes.len() as u64 {
        return Err(Error::format(
            0,
            format!("{name} section extends past end of file"),
        ));
    }
    Ok(())
}

pub fn validate_field_type(units: &[u16], allow_void: bool, pos: &mut usize) -> Result<()> {
    let mut arrays = 0usize;
    while *pos < units.len() && units[*pos] == u16::from(b'[') {
        arrays += 1;
        *pos += 1;
        if arrays > 255 {
            return Err(Error::format(0, "descriptor array dimension exceeds 255"));
        }
    }
    if *pos >= units.len() {
        return Err(Error::format(0, "truncated type descriptor"));
    }
    let ch = units[*pos];
    *pos += 1;
    if ch == u16::from(b'L') {
        let start = *pos;
        while *pos < units.len() && units[*pos] != u16::from(b';') {
            let u = units[*pos];
            if matches!(u, 46 | 91 | 93 | 60 | 62) || u < 0x20 {
                return Err(Error::format(0, "forbidden character in class descriptor"));
            }
            *pos += 1;
        }
        if *pos >= units.len() || *pos == start || units[*pos - 1] == u16::from(b'/') {
            return Err(Error::format(0, "malformed L...; class descriptor"));
        }
        *pos += 1;
        return Ok(());
    }
    match u8::try_from(ch).unwrap_or(0) {
        b'Z' | b'B' | b'C' | b'S' | b'I' | b'J' | b'F' | b'D' => Ok(()),
        b'V' if allow_void && arrays == 0 => Ok(()),
        b'V' => Err(Error::format(
            0,
            "void is only valid as a non-array return type",
        )),
        _ => Err(Error::format(0, "invalid type descriptor token")),
    }
}

pub fn is_valid_type_descriptor(units: &[u16], allow_void: bool) -> bool {
    let mut pos = 0;
    validate_field_type(units, allow_void, &mut pos).is_ok() && pos == units.len()
}

pub fn is_valid_member_name(units: &[u16], method: bool, allow_init: bool) -> bool {
    if units.is_empty() {
        return false;
    }
    if allow_init && method {
        let init = [60, 105, 110, 105, 116, 62];
        let clinit = [60, 99, 108, 105, 110, 105, 116, 62];
        if units == init || units == clinit {
            return true;
        }
    }
    for &u in units {
        if u < 0x20 || u == 0x7f {
            return false;
        }
        if matches!(
            char::from_u32(u32::from(u)),
            Some('<' | '>' | ';' | '[' | ']' | '.' | '/')
        ) {
            return false;
        }
    }
    true
}
