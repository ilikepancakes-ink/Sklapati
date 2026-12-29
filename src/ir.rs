// SPDX-License-Identifier: GPL-3.0-only

use crate::dex::{write_sleb, write_uleb, CodeItem, TryItem};
use crate::error::{Error, Result};
use crate::opcode::{info, Format};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    Packed {
        first_key: i32,
        targets: Vec<i32>,
        owners: Vec<u32>,
    },
    Sparse {
        keys: Vec<i32>,
        targets: Vec<i32>,
        owners: Vec<u32>,
    },
    Array {
        element_width: u16,
        size: u32,
        data: Vec<u16>,
        referenced: bool,
    },
}

impl Payload {
    pub fn code_width(&self) -> usize {
        match self {
            Payload::Packed { targets, .. } => 4 + 2 * targets.len(),
            Payload::Sparse { targets, .. } => 2 + 4 * targets.len(),
            Payload::Array { data, .. } => 4 + data.len(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum NodeKind {
    Raw(Vec<u16>),
    Branch {
        unit0: u16,
        op: u8,
        target_old: u32,
    },
    Switch {
        unit0: u16,
        op: u8,
        payload_old: u32,
    },
    FillArray {
        unit0: u16,
        payload_old: u32,
    },
    Payload(Payload),
    AlignNop,
}

#[derive(Debug, Clone)]
pub struct Node {
    pub old_addr: u32,
    pub kind: NodeKind,
}

impl Node {
    pub fn code_width(&self) -> usize {
        match &self.kind {
            NodeKind::Raw(u) => u.len(),
            NodeKind::Branch { op, .. } => info(*op).width as usize,
            NodeKind::Switch { .. } | NodeKind::FillArray { .. } => 3,
            NodeKind::Payload(p) => p.code_width(),
            NodeKind::AlignNop => 1,
        }
    }

    pub fn as_raw(&self) -> Option<&[u16]> {
        match &self.kind {
            NodeKind::Raw(u) => Some(u),
            _ => None,
        }
    }
}

pub fn branch_target(pc: u32, units: &[u16]) -> Result<i64> {
    let op = (units[0] & 0xff) as u8;
    let off: i64 = match op {
        0x28 => i64::from((units[0] >> 8) as u8 as i8),
        0x29 | 0x32..=0x3d => i64::from(units[1] as i16),
        0x2a => i64::from(i32::from_le_bytes([
            units[1] as u8,
            (units[1] >> 8) as u8,
            units[2] as u8,
            (units[2] >> 8) as u8,
        ])),
        _ => {
            return Err(Error::format(
                0,
                format!("opcode {op:#x} is not a branch instruction"),
            ))
        }
    };
    Ok(i64::from(pc) + off)
}

pub fn format_offset(units: &[u16]) -> i32 {
    i32::from_le_bytes([
        units[1] as u8,
        (units[1] >> 8) as u8,
        units[2] as u8,
        (units[2] >> 8) as u8,
    ])
}

pub fn check_reg(reg: u32, wide: bool, registers_size: u16, pc: u32, mnemonic: &str) -> Result<()> {
    let limit = u32::from(registers_size);
    let top = reg + if wide { 2 } else { 1 };
    if top > limit {
        return Err(Error::verify(
            "E1201",
            format!(
                "at {pc:#x}: {mnemonic} register v{reg}{} outside registers_size {limit}",
                if wide { " pair" } else { "" }
            ),
        ));
    }
    Ok(())
}

pub fn validate_registers(registers_size: u16, u: &[u16], pc: u32) -> Result<()> {
    let op = (u[0] & 0xff) as u8;
    let meta = info(op);
    if !meta.valid {
        return Err(Error::verify(
            "E1200",
            format!("at {pc:#x}: unused opcode {op:#x}"),
        ));
    }
    if u.len() < meta.width as usize {
        return Err(Error::verify(
            "E1204",
            format!("at {pc:#x}: {} operand slice too short", meta.mnemonic),
        ));
    }
    let a = u32::from((u[0] >> 8) & 0x0f);
    let b = u32::from((u[0] >> 12) & 0x0f);
    let aa = u32::from((u[0] >> 8) & 0xff);
    let check = |r: u32, kind: u8| -> Result<()> {
        if kind != 0 {
            check_reg(r, kind == 2, registers_size, pc, meta.mnemonic)
        } else {
            Ok(())
        }
    };
    match meta.format {
        Format::F10X | Format::F10T | Format::F20T | Format::F30T => {}
        Format::F11X
        | Format::F21C
        | Format::F21S
        | Format::F21H
        | Format::F21T
        | Format::F31I
        | Format::F31T
        | Format::F31C
        | Format::F51L => check(aa, meta.a_reg)?,
        Format::F12X => {
            check(a, meta.a_reg)?;
            check(b, meta.b_reg)?;
        }
        Format::F11N => check(a, meta.a_reg)?,
        Format::F22X => {
            check(aa, meta.a_reg)?;
            check(u32::from(u[1]), meta.b_reg)?;
        }
        Format::F32X => {
            check(u32::from(u[1]), meta.a_reg)?;
            check(u32::from(u[2]), meta.b_reg)?;
        }
        Format::F23X => {
            check(aa, meta.a_reg)?;
            check(u32::from(u[1] & 0xff), meta.b_reg)?;
            check(u32::from(u[1] >> 8), meta.c_reg)?;
        }
        Format::F22B => {
            check(a, meta.a_reg)?;
            check(u32::from(u[1] & 0xff), meta.b_reg)?;
        }
        Format::F22T | Format::F22S | Format::F22C => {
            check(a, meta.a_reg)?;
            check(b, meta.b_reg)?;
        }
        Format::F35C | Format::F45CC => {
            let count = u32::from((u[0] >> 12) & 0x0f);
            if count > 5 {
                return Err(Error::verify(
                    "E1202",
                    format!("at {pc:#x}: {} argument count {count} > 5", meta.mnemonic),
                ));
            }
            let all = [
                u32::from(u[2] & 0xf),
                u32::from((u[2] >> 4) & 0xf),
                u32::from((u[2] >> 8) & 0xf),
                u32::from((u[2] >> 12) & 0xf),
                u32::from((u[0] >> 8) & 0xf),
            ];
            for &r in all.iter().take(count as usize) {
                if r >= u32::from(registers_size) {
                    return Err(Error::verify(
                        "E1202",
                        format!(
                            "at {pc:#x}: {} register v{r} outside registers_size {registers_size}",
                            meta.mnemonic
                        ),
                    ));
                }
            }
        }
        Format::F3RC | Format::F4RCC => {
            let count = aa;
            let first = u32::from(u[2]);
            if first + count > u32::from(registers_size) {
                return Err(Error::verify("E1203", format!("at {pc:#x}: {} register range v{first}..v{} outside registers_size {registers_size}", meta.mnemonic, first + count.saturating_sub(1))));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct MethodIr {
    pub nodes: Vec<Node>,
    pub old_insns_size: u32,
    pub entry_points: HashSet<u32>,
}

fn check_executable_target(
    t: i64,
    insns_size: u32,
    index_by_addr: &HashMap<u32, usize>,
    nodes: &[Node],
) -> Result<()> {
    if t < 0 || t >= i64::from(insns_size) {
        return Err(Error::verify(
            "E1229",
            format!("switch target {t:#x} outside code"),
        ));
    }
    let idx = index_by_addr.get(&(t as u32)).copied().ok_or_else(|| {
        Error::verify("E1229", format!("switch target {t:#x} splits instruction"))
    })?;
    if matches!(nodes[idx].kind, NodeKind::Payload(_)) {
        return Err(Error::verify("E1229", "switch target points into payload"));
    }
    Ok(())
}

fn add_handler_target(
    addr: u32,
    insns_size: u32,
    index_by_addr: &HashMap<u32, usize>,
    nodes: &[Node],
    entry: &mut HashSet<u32>,
) -> Result<()> {
    if addr >= insns_size {
        return Err(Error::verify(
            "E1235",
            format!("exception handler target {addr:#x} outside code"),
        ));
    }
    let idx = index_by_addr
        .get(&addr)
        .copied()
        .ok_or_else(|| Error::verify("E1235", "exception handler target splits instruction"))?;
    if matches!(nodes[idx].kind, NodeKind::Payload(_)) {
        return Err(Error::verify("E1235", "exception handler targets payload"));
    }
    entry.insert(addr);
    Ok(())
}

impl MethodIr {
    pub fn parse(code: &CodeItem, handler_type_check: impl Fn(u32) -> bool) -> Result<Self> {
        let insns = &code.insns;
        let mut nodes = Vec::new();
        let mut pc = 0usize;
        while pc < insns.len() {
            let u0 = insns[pc];
            let op = (u0 & 0xff) as u8;
            let meta = info(op);
            if op != 0 && !meta.valid {
                return Err(Error::verify(
                    "E1200",
                    format!("at {pc:#x}: unused opcode {op:#x}"),
                ));
            }
            let addr = pc as u32;
            if op == 0 {
                match u0 >> 8 {
                    0x00 => {
                        nodes.push(Node {
                            old_addr: addr,
                            kind: NodeKind::Raw(vec![u0]),
                        });
                        pc += 1;
                    }
                    0x01 => {
                        if pc % 2 != 0 {
                            return Err(Error::verify(
                                "E1210",
                                "packed-switch-payload at odd address",
                            ));
                        }
                        if pc + 4 > insns.len() {
                            return Err(Error::format(
                                pc,
                                "truncated packed-switch-payload header",
                            ));
                        }
                        let size = insns[pc + 1] as usize;
                        let width = 4 + 2 * size;
                        if pc + width > insns.len() {
                            return Err(Error::verify(
                                "E1211",
                                "packed-switch-payload extends past instructions",
                            ));
                        }
                        let first_key = i32::from_le_bytes([
                            insns[pc + 2] as u8,
                            (insns[pc + 2] >> 8) as u8,
                            insns[pc + 3] as u8,
                            (insns[pc + 3] >> 8) as u8,
                        ]);
                        let mut targets = Vec::with_capacity(size);
                        for i in 0..size {
                            let p = pc + 4 + i * 2;
                            targets.push(i32::from_le_bytes([
                                insns[p] as u8,
                                (insns[p] >> 8) as u8,
                                insns[p + 1] as u8,
                                (insns[p + 1] >> 8) as u8,
                            ]));
                        }
                        nodes.push(Node {
                            old_addr: addr,
                            kind: NodeKind::Payload(Payload::Packed {
                                first_key,
                                targets,
                                owners: Vec::new(),
                            }),
                        });
                        pc += width;
                    }
                    0x02 => {
                        if pc % 2 != 0 {
                            return Err(Error::verify(
                                "E1210",
                                "sparse-switch-payload at odd address",
                            ));
                        }
                        if pc + 2 > insns.len() {
                            return Err(Error::format(
                                pc,
                                "truncated sparse-switch-payload header",
                            ));
                        }
                        let size = insns[pc + 1] as usize;
                        let width = 2 + 4 * size;
                        if pc + width > insns.len() {
                            return Err(Error::verify(
                                "E1212",
                                "sparse-switch-payload extends past instructions",
                            ));
                        }
                        let read_i32 = |p: usize| {
                            i32::from_le_bytes([
                                insns[p] as u8,
                                (insns[p] >> 8) as u8,
                                insns[p + 1] as u8,
                                (insns[p + 1] >> 8) as u8,
                            ])
                        };
                        let keys: Vec<i32> = (0..size).map(|i| read_i32(pc + 2 + i * 2)).collect();
                        for w in keys.windows(2) {
                            if w[0] >= w[1] {
                                return Err(Error::verify(
                                    "E1213",
                                    "sparse-switch keys are not strictly increasing",
                                ));
                            }
                        }
                        let targets: Vec<i32> = (0..size)
                            .map(|i| read_i32(pc + 2 + 2 * size + i * 2))
                            .collect();
                        nodes.push(Node {
                            old_addr: addr,
                            kind: NodeKind::Payload(Payload::Sparse {
                                keys,
                                targets,
                                owners: Vec::new(),
                            }),
                        });
                        pc += width;
                    }
                    0x03 => {
                        if pc % 2 != 0 {
                            return Err(Error::verify(
                                "E1210",
                                "fill-array-data-payload at odd address",
                            ));
                        }
                        if pc + 4 > insns.len() {
                            return Err(Error::format(
                                pc,
                                "truncated fill-array-data-payload header",
                            ));
                        }
                        let element_width = insns[pc + 1];
                        if !matches!(element_width, 1 | 2 | 4 | 8) {
                            return Err(Error::verify(
                                "E1214",
                                format!("unsupported fill-array element width {element_width}"),
                            ));
                        }
                        let size = u32::from_le_bytes([
                            insns[pc + 2] as u8,
                            (insns[pc + 2] >> 8) as u8,
                            insns[pc + 3] as u8,
                            (insns[pc + 3] >> 8) as u8,
                        ]);
                        let data_units = (u64::from(element_width) * u64::from(size)).div_ceil(2);
                        let width = 4usize
                            .checked_add(
                                usize::try_from(data_units).map_err(|_| {
                                    Error::verify("E1214", "array data size overflow")
                                })?,
                            )
                            .ok_or_else(|| Error::verify("E1214", "array data size overflow"))?;
                        if pc + width > insns.len() {
                            return Err(Error::verify(
                                "E1214",
                                "fill-array-data-payload extends past instructions",
                            ));
                        }
                        let data = insns[pc + 4..pc + width].to_vec();
                        nodes.push(Node {
                            old_addr: addr,
                            kind: NodeKind::Payload(Payload::Array {
                                element_width,
                                size,
                                data,
                                referenced: false,
                            }),
                        });
                        pc += width;
                    }
                    other => {
                        return Err(Error::verify(
                            "E1215",
                            format!("at {pc:#x}: unknown nop pseudo-opcode {other:#x}"),
                        ))
                    }
                }
                continue;
            }
            let width = meta.width as usize;
            if width < 1 || pc + width > insns.len() {
                return Err(Error::verify(
                    "E1204",
                    format!(
                        "at {pc:#x}: {} width {width} exceeds insns_size",
                        meta.mnemonic
                    ),
                ));
            }
            let u = &insns[pc..pc + width];
            validate_registers(code.registers_size, u, addr)?;
            if matches!(op, 0x28 | 0x29 | 0x2a | 0x32..=0x3d) {
                let target = branch_target(addr, u)?;
                if target < 0 || target >= i64::from(code.insns_size()) {
                    return Err(Error::verify(
                        "E1220",
                        format!("at {pc:#x}: branch target {target:#x} outside method code"),
                    ));
                }
                nodes.push(Node {
                    old_addr: addr,
                    kind: NodeKind::Branch {
                        unit0: u[0],
                        op,
                        target_old: target as u32,
                    },
                });
            } else if matches!(op, 0x2b | 0x2c) {
                let target = i64::from(addr) + i64::from(format_offset(u));
                if target < 0 || target >= i64::from(code.insns_size()) {
                    return Err(Error::verify(
                        "E1221",
                        "switch payload target outside method code",
                    ));
                }
                nodes.push(Node {
                    old_addr: addr,
                    kind: NodeKind::Switch {
                        unit0: u[0],
                        op,
                        payload_old: target as u32,
                    },
                });
            } else if op == 0x26 {
                let target = i64::from(addr) + i64::from(format_offset(u));
                if target < 0 || target >= i64::from(code.insns_size()) {
                    return Err(Error::verify(
                        "E1222",
                        "array payload target outside method code",
                    ));
                }
                nodes.push(Node {
                    old_addr: addr,
                    kind: NodeKind::FillArray {
                        unit0: u[0],
                        payload_old: target as u32,
                    },
                });
            } else {
                nodes.push(Node {
                    old_addr: addr,
                    kind: NodeKind::Raw(u.to_vec()),
                });
            }
            pc += width;
        }

        let index_by_addr: HashMap<u32, usize> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.old_addr, i))
            .collect();
        let mut entry_points = HashSet::new();
        let mut switch_links = Vec::new();
        let mut array_indices = Vec::new();
        for node in &nodes {
            match &node.kind {
                NodeKind::Branch { target_old, .. } => {
                    let target_idx = index_by_addr.get(target_old).copied().ok_or_else(|| {
                        Error::verify(
                            "E1223",
                            format!("branch target {target_old:#x} is mid-instruction"),
                        )
                    })?;
                    if matches!(nodes[target_idx].kind, NodeKind::Payload(_)) {
                        return Err(Error::verify("E1224", "branch targets pseudo-payload"));
                    }
                    entry_points.insert(*target_old);
                }
                NodeKind::Switch {
                    payload_old, op, ..
                } => {
                    let pidx = index_by_addr.get(payload_old).copied().ok_or_else(|| {
                        Error::verify(
                            "E1225",
                            "switch payload offset is not an instruction boundary",
                        )
                    })?;
                    let expected_packed = *op == 0x2b;
                    let switch_addr = node.old_addr;
                    match (&nodes[pidx].kind, expected_packed) {
                        (NodeKind::Payload(Payload::Packed { targets, .. }), true)
                        | (NodeKind::Payload(Payload::Sparse { targets, .. }), false) => {
                            for &rel in targets {
                                check_executable_target(
                                    i64::from(switch_addr) + i64::from(rel),
                                    code.insns_size(),
                                    &index_by_addr,
                                    &nodes,
                                )?;
                            }
                        }
                        _ => {
                            return Err(Error::verify(
                                "E1225",
                                "switch references mismatched payload type",
                            ))
                        }
                    }
                    switch_links.push((pidx, switch_addr));
                }
                NodeKind::FillArray { payload_old, .. } => {
                    let pidx = index_by_addr.get(payload_old).copied().ok_or_else(|| {
                        Error::verify(
                            "E1226",
                            "array payload offset is not an instruction boundary",
                        )
                    })?;
                    if !matches!(nodes[pidx].kind, NodeKind::Payload(Payload::Array { .. })) {
                        return Err(Error::verify(
                            "E1226",
                            "fill-array-data references non-array payload",
                        ));
                    }
                    array_indices.push(pidx);
                }
                _ => {}
            }
        }
        for (pidx, switch_addr) in switch_links {
            if let NodeKind::Payload(
                Payload::Packed { owners, .. } | Payload::Sparse { owners, .. },
            ) = &mut nodes[pidx].kind
            {
                owners.push(switch_addr);
            }
        }
        for pidx in array_indices {
            if let NodeKind::Payload(Payload::Array { referenced, .. }) = &mut nodes[pidx].kind {
                *referenced = true;
            }
        }
        for node in &nodes {
            if let NodeKind::Payload(p) = &node.kind {
                match p {
                    Payload::Packed { owners, .. } | Payload::Sparse { owners, .. }
                        if owners.is_empty() =>
                    {
                        return Err(Error::verify("E1227", "switch payload is never referenced"))
                    }
                    Payload::Array {
                        referenced: false, ..
                    } => return Err(Error::verify("E1228", "array payload is never referenced")),
                    _ => {}
                }
            }
        }

        let mut last_end = 0u32;
        let mut handler_by_off = HashMap::new();
        for (idx, &off) in code.handler_offsets.iter().enumerate() {
            handler_by_off.insert(off, idx);
        }
        for (ti, tr) in code.tries.iter().enumerate() {
            let end = tr.start_addr + u32::from(tr.insn_count);
            if tr.insn_count == 0 || end > code.insns_size() {
                return Err(Error::verify(
                    "E1230",
                    format!("try_item {ti} has invalid range"),
                ));
            }
            if ti > 0 && tr.start_addr < last_end {
                return Err(Error::verify(
                    "E1231",
                    "try_item overlaps or is out of order",
                ));
            }
            last_end = end;
            for &boundary in &[tr.start_addr, end] {
                if boundary != code.insns_size() {
                    let idx = index_by_addr.get(&boundary).copied().ok_or_else(|| {
                        Error::verify("E1232", "try boundary splits an instruction")
                    })?;
                    if matches!(nodes[idx].kind, NodeKind::Payload(_)) {
                        return Err(Error::verify(
                            "E1232",
                            "try boundary splits payload alignment",
                        ));
                    }
                }
            }
            if !handler_by_off.contains_key(&usize::from(tr.handler_off)) {
                return Err(Error::verify(
                    "E1233",
                    "try handler_off does not point to a handler start",
                ));
            }
        }
        for h in &code.handlers {
            for &(type_idx, addr) in &h.typed {
                if !handler_type_check(type_idx) {
                    return Err(Error::verify("E1234", "catch type_idx out of bounds"));
                }
                add_handler_target(
                    addr,
                    code.insns_size(),
                    &index_by_addr,
                    &nodes,
                    &mut entry_points,
                )?;
            }
            if let Some(addr) = h.catch_all {
                add_handler_target(
                    addr,
                    code.insns_size(),
                    &index_by_addr,
                    &nodes,
                    &mut entry_points,
                )?;
            }
        }

        Ok(Self {
            nodes,
            old_insns_size: code.insns_size(),
            entry_points,
        })
    }

    pub fn resolve_target_index(
        nodes: &[Node],
        target_old: u32,
        addr_to_idx: &HashMap<u32, usize>,
    ) -> Result<usize> {
        if let Some(&i) = addr_to_idx.get(&target_old) {
            if !matches!(nodes[i].kind, NodeKind::Payload(_)) {
                return Ok(i);
            }
        }
        let start = nodes
            .binary_search_by_key(&target_old, |n| n.old_addr)
            .unwrap_or_else(|i| i);
        for (i, n) in nodes.iter().enumerate().skip(start) {
            if n.old_addr >= target_old && !matches!(n.kind, NodeKind::Payload(_)) {
                return Ok(i);
            }
        }
        Err(Error::verify(
            "E1261",
            format!("target {target_old:#x} has no surviving instruction target"),
        ))
    }

    pub fn reachable_set(&self, code: &CodeItem) -> Result<Vec<bool>> {
        reachable_set_for_nodes(&self.nodes, code)
    }

    pub fn layout_and_encode(&self, nodes: &[Node], code: &CodeItem) -> Result<EncodedCode> {
        let mut placed = Vec::with_capacity(nodes.len() + 8);
        let mut pc = 0u32;
        for n in nodes {
            if matches!(n.kind, NodeKind::Payload(_)) && pc % 2 != 0 {
                placed.push((u32::MAX, pc, NodeKind::AlignNop));
                pc += 1;
            }
            let width = n.code_width() as u32;
            placed.push((n.old_addr, pc, n.kind.clone()));
            pc = pc
                .checked_add(width)
                .ok_or_else(|| Error::verify("E1250", "optimized code size overflow"))?;
        }
        let active_units = pc;
        if pc > self.old_insns_size {
            return Err(Error::verify(
                "E1250",
                "compacted code exceeds original insns_size",
            ));
        }
        // Pad tail to the original insns_size so ART's map_list code_item traversal
        // lands on the exact same subsequent file offsets.
        let new_insns_size = self.old_insns_size;
        while pc < self.old_insns_size {
            placed.push((u32::MAX, pc, NodeKind::AlignNop));
            pc += 1;
        }

        let mut exact_new_addr = HashMap::new();
        let mut surviving_starts = Vec::new();
        for (old_addr, new_addr, kind) in &placed {
            if *old_addr != u32::MAX {
                exact_new_addr.insert(*old_addr, *new_addr);
                if !matches!(kind, NodeKind::Payload(_)) {
                    surviving_starts.push((*old_addr, *new_addr));
                }
            }
        }
        surviving_starts.sort_unstable_by_key(|x| x.0);
        let map_boundary = |addr: u32| -> u32 {
            if addr >= self.old_insns_size {
                return new_insns_size;
            }
            match surviving_starts.binary_search_by_key(&addr, |x| x.0) {
                Ok(i) => surviving_starts[i].1,
                Err(i) => surviving_starts
                    .get(i)
                    .map(|x| x.1)
                    .unwrap_or(new_insns_size),
            }
        };
        let map_target = |addr: u32| -> Result<u32> {
            if let Some(&a) = exact_new_addr.get(&addr) {
                return Ok(a);
            }
            let mapped = map_boundary(addr);
            if mapped < new_insns_size {
                Ok(mapped)
            } else {
                Err(Error::verify(
                    "E1251",
                    "target became invalid after optimization",
                ))
            }
        };

        let mut switch_new_by_old = HashMap::new();
        for (old_addr, new_pos, kind) in &placed {
            if matches!(kind, NodeKind::Switch { .. }) {
                switch_new_by_old.insert(*old_addr, *new_pos);
            }
        }

        let mut out: Vec<u16> = Vec::with_capacity(new_insns_size as usize);
        for (_old_addr, new_pos, kind) in &placed {
            debug_assert_eq!(out.len() as u32, *new_pos);
            match kind {
                NodeKind::Raw(u) => out.extend_from_slice(u),
                NodeKind::AlignNop => out.push(0),
                NodeKind::Branch {
                    unit0,
                    op,
                    target_old,
                } => {
                    let t_new = map_target(*target_old)?;
                    let delta = i64::from(t_new) - i64::from(*new_pos);
                    match op {
                        0x28 => {
                            let d = i8::try_from(delta).map_err(|_| {
                                Error::verify("E1252", "goto branch offset no longer fits i8")
                            })?;
                            out.push(0x0028 | (u16::from(d as u8) << 8));
                        }
                        0x29 => {
                            let d = i16::try_from(delta)
                                .map_err(|_| Error::verify("E1252", "goto/16 offset overflow"))?;
                            out.push(0x0029);
                            out.push(d as u16);
                        }
                        0x2a => {
                            let d = i32::try_from(delta)
                                .map_err(|_| Error::verify("E1252", "goto/32 offset overflow"))?;
                            out.push(0x002a);
                            out.push(d as u16);
                            out.push((d as u32 >> 16) as u16);
                        }
                        0x32..=0x3d => {
                            let d = i16::try_from(delta)
                                .map_err(|_| Error::verify("E1252", "if-test offset overflow"))?;
                            out.push((unit0 & 0xff00) | u16::from(*op));
                            out.push(d as u16);
                        }
                        _ => return Err(Error::verify("E1252", "invalid branch node in layout")),
                    }
                }
                NodeKind::Switch {
                    unit0, payload_old, ..
                } => {
                    let p_new = *exact_new_addr
                        .get(payload_old)
                        .ok_or_else(|| Error::verify("E1253", "switch payload removed"))?;
                    let d = i32::try_from(i64::from(p_new) - i64::from(*new_pos))
                        .map_err(|_| Error::verify("E1253", "switch payload offset overflow"))?;
                    out.push(*unit0);
                    out.push(d as u16);
                    out.push((d as u32 >> 16) as u16);
                }
                NodeKind::FillArray { unit0, payload_old } => {
                    let p_new = *exact_new_addr
                        .get(payload_old)
                        .ok_or_else(|| Error::verify("E1253", "array payload removed"))?;
                    let d = i32::try_from(i64::from(p_new) - i64::from(*new_pos))
                        .map_err(|_| Error::verify("E1253", "array payload offset overflow"))?;
                    out.push(*unit0);
                    out.push(d as u16);
                    out.push((d as u32 >> 16) as u16);
                }
                NodeKind::Payload(p) => match p {
                    Payload::Packed {
                        first_key,
                        targets,
                        owners,
                    } => {
                        out.push(0x0100);
                        out.push(targets.len() as u16);
                        out.push(*first_key as u16);
                        out.push((*first_key >> 16) as u16);
                        for t in
                            encode_switch_targets(targets, owners, &switch_new_by_old, &map_target)?
                        {
                            out.push(t as u16);
                            out.push((t as u32 >> 16) as u16);
                        }
                    }
                    Payload::Sparse {
                        keys,
                        targets,
                        owners,
                    } => {
                        out.push(0x0200);
                        out.push(targets.len() as u16);
                        for &k in keys {
                            out.push(k as u16);
                            out.push((k as u32 >> 16) as u16);
                        }
                        for t in
                            encode_switch_targets(targets, owners, &switch_new_by_old, &map_target)?
                        {
                            out.push(t as u16);
                            out.push((t as u32 >> 16) as u16);
                        }
                    }
                    Payload::Array {
                        element_width,
                        size,
                        data,
                        ..
                    } => {
                        out.push(0x0300);
                        out.push(*element_width);
                        out.push(*size as u16);
                        out.push((size >> 16) as u16);
                        out.extend_from_slice(data);
                    }
                },
            }
        }
        if out.len() != new_insns_size as usize {
            return Err(Error::verify("E1254", "layout length mismatch"));
        }

        let mut old_handler_index = HashMap::new();
        for (i, &off) in code.handler_offsets.iter().enumerate() {
            old_handler_index.insert(off as u32, i);
        }
        let mut handler_bytes = Vec::new();
        if !code.tries.is_empty() {
            write_uleb(code.handlers.len() as u32, &mut handler_bytes);
            let mut new_offsets = Vec::with_capacity(code.handlers.len());
            for h in &code.handlers {
                new_offsets.push(handler_bytes.len());
                let size_val: i32 = if h.catch_all.is_some() {
                    -(h.typed.len() as i32)
                } else {
                    h.typed.len() as i32
                };
                write_sleb(size_val, &mut handler_bytes);
                for &(ty, target) in &h.typed {
                    write_uleb(ty, &mut handler_bytes);
                    write_uleb(map_target(target)?, &mut handler_bytes);
                }
                if let Some(target) = h.catch_all {
                    write_uleb(map_target(target)?, &mut handler_bytes);
                }
            }
            let mut tries = Vec::with_capacity(code.tries.len());
            for tr in &code.tries {
                let s = map_boundary(tr.start_addr);
                let e = map_boundary(tr.start_addr + u32::from(tr.insn_count));
                if e <= s {
                    return Err(Error::verify("E1255", "optimization emptied a try block"));
                }
                let hidx = *old_handler_index
                    .get(&u32::from(tr.handler_off))
                    .ok_or_else(|| Error::verify("E1255", "missing original handler offset"))?;
                let new_hoff = u16::try_from(new_offsets[hidx])
                    .map_err(|_| Error::verify("E1255", "handler byte offset exceeds u16"))?;
                tries.push(TryItem {
                    start_addr: s,
                    insn_count: (e - s) as u16,
                    handler_off: new_hoff,
                });
            }
            let parsed_new_len =
                16 + out.len() * 2 + (out.len() % 2) * 2 + tries.len() * 8 + handler_bytes.len();
            let align4 = |v: usize| (v + 3) & !3;
            if align4(code.code_off + parsed_new_len) != align4(code.code_off + code.byte_len) {
                return Err(Error::verify(
                    "E1258",
                    "re-encoded handler list would shift subsequent code_item map boundary",
                ));
            }
            return Ok(EncodedCode {
                insns: out,
                tries,
                handler_bytes,
                byte_len: code.byte_len,
                new_insns_size,
                active_units,
                address_map: AddressMap {
                    pairs: surviving_starts,
                    old_insns_size: self.old_insns_size,
                    new_insns_size,
                },
            });
        }
        Ok(EncodedCode {
            insns: out,
            tries: Vec::new(),
            handler_bytes: Vec::new(),
            byte_len: 16 + new_insns_size as usize * 2,
            new_insns_size,
            active_units,
            address_map: AddressMap {
                pairs: surviving_starts,
                old_insns_size: self.old_insns_size,
                new_insns_size,
            },
        })
    }
}

fn encode_switch_targets(
    targets: &[i32],
    owners: &[u32],
    switch_new_by_old: &HashMap<u32, u32>,
    map_target: &impl Fn(u32) -> Result<u32>,
) -> Result<Vec<i32>> {
    let owner_old = *owners
        .first()
        .ok_or_else(|| Error::verify("E1256", "switch payload has no owner"))?;
    let switch_new = *switch_new_by_old
        .get(&owner_old)
        .ok_or_else(|| Error::verify("E1256", "switch owner was removed"))?;
    let mut result = Vec::with_capacity(targets.len());
    for &rel in targets {
        let old_target = i64::from(owner_old) + i64::from(rel);
        if old_target < 0 || old_target > i64::from(u32::MAX) {
            return Err(Error::verify("E1256", "switch case target out of range"));
        }
        let new_t = map_target(old_target as u32)?;
        result.push(
            i32::try_from(i64::from(new_t) - i64::from(switch_new))
                .map_err(|_| Error::verify("E1256", "switch case offset overflow"))?,
        );
    }
    for &other_owner in &owners[1..] {
        let other_new = *switch_new_by_old
            .get(&other_owner)
            .ok_or_else(|| Error::verify("E1256", "shared switch owner removed"))?;
        for (i, &rel) in targets.iter().enumerate() {
            let old_target = (i64::from(other_owner) + i64::from(rel)) as u32;
            if i64::from(map_target(old_target)?) - i64::from(other_new) != i64::from(result[i]) {
                return Err(Error::verify(
                    "E1257",
                    "shared switch payload would require divergent target offsets",
                ));
            }
        }
    }
    Ok(result)
}

pub fn reachable_set_for_nodes(nodes: &[Node], code: &CodeItem) -> Result<Vec<bool>> {
    let addr_to_idx: HashMap<u32, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.old_addr, i))
        .collect();
    let mut reachable = vec![false; nodes.len()];
    let mut queue = VecDeque::new();
    if !nodes.is_empty() {
        enqueue_node(0, &mut reachable, &mut queue);
    }
    for tr in &code.tries {
        let end = tr.start_addr + u32::from(tr.insn_count);
        for (i, n) in nodes.iter().enumerate() {
            if n.old_addr >= tr.start_addr
                && n.old_addr < end
                && !matches!(n.kind, NodeKind::Payload(_))
            {
                enqueue_node(i, &mut reachable, &mut queue);
            }
        }
    }
    for h in &code.handlers {
        for a in h.typed.iter().map(|x| x.1).chain(h.catch_all) {
            if let Some(&i) = addr_to_idx.get(&a) {
                enqueue_node(i, &mut reachable, &mut queue);
            }
        }
    }

    while let Some(i) = queue.pop_front() {
        let next = if i + 1 < nodes.len() {
            Some(i + 1)
        } else {
            None
        };
        let push_fallthrough =
            |reachable: &mut Vec<bool>, queue: &mut VecDeque<usize>| -> Result<()> {
                if let Some(n) = next {
                    if matches!(nodes[n].kind, NodeKind::Payload(_)) {
                        return Err(Error::verify(
                            "E1240",
                            "execution falls through into payload",
                        ));
                    }
                    enqueue_node(n, reachable, queue);
                }
                Ok(())
            };
        match &nodes[i].kind {
            NodeKind::Raw(u) => {
                let op = (u[0] & 0xff) as u8;
                if !matches!(op, 0x0e..=0x11 | 0x27) {
                    push_fallthrough(&mut reachable, &mut queue)?;
                }
            }
            NodeKind::FillArray { .. } => push_fallthrough(&mut reachable, &mut queue)?,
            NodeKind::Branch { op, target_old, .. } => {
                let t = MethodIr::resolve_target_index(nodes, *target_old, &addr_to_idx)?;
                enqueue_node(t, &mut reachable, &mut queue);
                if !matches!(op, 0x28..=0x2a) {
                    push_fallthrough(&mut reachable, &mut queue)?;
                }
            }
            NodeKind::Switch { payload_old, .. } => {
                if let Some(&pidx) = addr_to_idx.get(payload_old) {
                    if let NodeKind::Payload(
                        Payload::Packed { targets, .. } | Payload::Sparse { targets, .. },
                    ) = &nodes[pidx].kind
                    {
                        for &rel in targets {
                            let old_t = (i64::from(nodes[i].old_addr) + i64::from(rel)) as u32;
                            let ti = MethodIr::resolve_target_index(nodes, old_t, &addr_to_idx)?;
                            enqueue_node(ti, &mut reachable, &mut queue);
                        }
                    }
                }
                push_fallthrough(&mut reachable, &mut queue)?;
            }
            NodeKind::Payload(_) | NodeKind::AlignNop => {}
        }
    }
    Ok(reachable)
}

fn enqueue_node(i: usize, reachable: &mut [bool], queue: &mut VecDeque<usize>) {
    if !reachable[i] {
        reachable[i] = true;
        queue.push_back(i);
    }
}

#[derive(Debug, Clone)]
pub struct AddressMap {
    pub pairs: Vec<(u32, u32)>,
    pub old_insns_size: u32,
    pub new_insns_size: u32,
}

impl AddressMap {
    pub fn map(&self, addr: u32) -> u32 {
        if addr >= self.old_insns_size {
            return self.new_insns_size;
        }
        match self.pairs.binary_search_by_key(&addr, |x| x.0) {
            Ok(i) => self.pairs[i].1,
            Err(i) => self
                .pairs
                .get(i)
                .map(|x| x.1)
                .unwrap_or(self.new_insns_size),
        }
    }
}

pub struct EncodedCode {
    pub insns: Vec<u16>,
    pub tries: Vec<TryItem>,
    pub handler_bytes: Vec<u8>,
    pub byte_len: usize,
    pub new_insns_size: u32,
    pub active_units: u32,
    pub address_map: AddressMap,
}

impl std::fmt::Debug for EncodedCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncodedCode")
            .field("insns_len", &self.insns.len())
            .field("tries", &self.tries)
            .field("byte_len", &self.byte_len)
            .finish()
    }
}

pub fn standalone_code_bytes(code: &CodeItem, enc: &EncodedCode) -> Vec<u8> {
    let mut out = Vec::with_capacity(enc.byte_len);
    for v in [
        code.registers_size,
        code.ins_size,
        code.outs_size,
        enc.tries.len() as u16,
    ] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&code.debug_info_off.to_le_bytes());
    out.extend_from_slice(&(enc.insns.len() as u32).to_le_bytes());
    for &u in &enc.insns {
        out.extend_from_slice(&u.to_le_bytes());
    }
    if !enc.tries.is_empty() {
        if enc.insns.len() % 2 != 0 {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        for tr in &enc.tries {
            out.extend_from_slice(&tr.start_addr.to_le_bytes());
            out.extend_from_slice(&tr.insn_count.to_le_bytes());
            out.extend_from_slice(&tr.handler_off.to_le_bytes());
        }
        out.extend_from_slice(&enc.handler_bytes);
    }
    out
}

pub fn patch_code_item(out: &mut [u8], code: &CodeItem, enc: &EncodedCode) -> Result<()> {
    if enc.byte_len > code.byte_len {
        return Err(Error::verify(
            "E1260",
            "refusing to grow code_item in place",
        ));
    }
    let base = code.code_off;
    out[base..base + 2].copy_from_slice(&code.registers_size.to_le_bytes());
    out[base + 2..base + 4].copy_from_slice(&code.ins_size.to_le_bytes());
    out[base + 4..base + 6].copy_from_slice(&code.outs_size.to_le_bytes());
    out[base + 6..base + 8].copy_from_slice(&(enc.tries.len() as u16).to_le_bytes());
    out[base + 12..base + 16].copy_from_slice(&enc.new_insns_size.to_le_bytes());
    let mut cursor = base + 16;
    for &u in &enc.insns {
        out[cursor..cursor + 2].copy_from_slice(&u.to_le_bytes());
        cursor += 2;
    }
    if !enc.tries.is_empty() {
        if enc.insns.len() % 2 != 0 {
            out[cursor..cursor + 2].copy_from_slice(&0u16.to_le_bytes());
            cursor += 2;
        }
        for tr in &enc.tries {
            out[cursor..cursor + 4].copy_from_slice(&tr.start_addr.to_le_bytes());
            out[cursor + 4..cursor + 6].copy_from_slice(&tr.insn_count.to_le_bytes());
            out[cursor + 6..cursor + 8].copy_from_slice(&tr.handler_off.to_le_bytes());
            cursor += 8;
        }
        out[cursor..cursor + enc.handler_bytes.len()].copy_from_slice(&enc.handler_bytes);
        cursor += enc.handler_bytes.len();
    }
    for b in &mut out[cursor..base + code.byte_len] {
        *b = 0;
    }
    Ok(())
}
