// SPDX-License-Identifier: GPL-3.0-only

use crate::debug::read_debug_info;
use crate::dex::{CodeItem, DexFile};
use crate::error::Result;
use crate::ir::{
    patch_code_item, reachable_set_for_nodes, standalone_code_bytes, MethodIr, NodeKind,
};
use crate::verify::{checksums, verify_code_item_rules, verify_dex, VerifyOptions};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct OptimizeOptions {
    pub strict: bool,
    pub deny_runtime_bugs: bool,
    pub max_passes: usize,
}

impl Default for OptimizeOptions {
    fn default() -> Self {
        Self {
            strict: true,
            deny_runtime_bugs: false,
            max_passes: 4,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MethodReport {
    pub method_idx: u32,
    pub class_descriptor: String,
    pub name: String,
    pub code_off: u32,
    pub original_units: u32,
    pub final_units: u32,
    pub removed_self_moves: usize,
    pub simplified_identities: usize,
    pub folded_arithmetic: usize,
    pub removed_unreachable: usize,
    pub optimized: bool,
    pub skip_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OptimizeReport {
    pub methods_seen: usize,
    pub methods_optimized: usize,
    pub code_units_before: u32,
    pub code_units_after: u32,
    pub removed_self_moves: usize,
    pub simplified_identities: usize,
    pub folded_arithmetic: usize,
    pub removed_unreachable: usize,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub elapsed_ms: f64,
    pub methods: Vec<MethodReport>,
}

struct PassCounts {
    self_moves: usize,
    identities: usize,
    folded: usize,
    unreachable: usize,
    changed: bool,
}

type DebugPatch = (usize, Vec<u8>, usize);
type OptimizedMethod = (crate::ir::EncodedCode, Option<DebugPatch>, PassCounts);

pub fn optimize_dex(input: &[u8], options: &OptimizeOptions) -> Result<(Vec<u8>, OptimizeReport)> {
    let start = Instant::now();
    verify_dex(
        input,
        &VerifyOptions {
            strict: options.strict,
            deny_runtime_bugs: options.deny_runtime_bugs,
        },
    )?;
    let dex = DexFile::parse(input)?;
    let mut out = input.to_vec();
    let mut seen_code = HashSet::new();
    let mut report = OptimizeReport {
        methods_seen: 0,
        methods_optimized: 0,
        code_units_before: 0,
        code_units_after: 0,
        removed_self_moves: 0,
        simplified_identities: 0,
        folded_arithmetic: 0,
        removed_unreachable: 0,
        input_bytes: input.len(),
        output_bytes: input.len(),
        elapsed_ms: 0.0,
        methods: Vec::new(),
    };

    for (class_pos, methods) in dex.check_all_class_methods()? {
        let class_idx = dex.class_defs[class_pos].class_idx;
        let class_desc = dex
            .type_descriptor(class_idx)
            .map(crate::mutf8::utf16_to_lossy)
            .unwrap_or_default();
        for m in methods {
            if m.code_off == 0 {
                continue;
            }
            report.methods_seen += 1;
            let code = CodeItem::read(input, m.code_off as usize)?;
            let method_id = &dex.method_ids[m.method_idx as usize];
            let method_name = dex.string_lossy(method_id.name_idx).unwrap_or_default();
            let original_units = code.insns_size();
            if !seen_code.insert(m.code_off) {
                continue;
            }

            let base_report =
                |optimized: bool, final_units: u32, skip: Option<String>| MethodReport {
                    method_idx: m.method_idx,
                    class_descriptor: class_desc.clone(),
                    name: method_name.clone(),
                    code_off: m.code_off,
                    original_units,
                    final_units,
                    removed_self_moves: 0,
                    simplified_identities: 0,
                    folded_arithmetic: 0,
                    removed_unreachable: 0,
                    optimized,
                    skip_reason: skip,
                };

            match optimize_one(&dex, &code, input, m.method_idx, m.access_flags, options) {
                Ok(Some((enc, new_debug, counts))) => {
                    if let Some((off, bytes, capacity)) = &new_debug {
                        if bytes.len() > *capacity {
                            report.code_units_before += original_units;
                            report.code_units_after += original_units;
                            report.methods.push(base_report(
                                false,
                                original_units,
                                Some("remapped debug_info would not fit in place".into()),
                            ));
                            continue;
                        }
                        out[*off..*off + bytes.len()].copy_from_slice(bytes);
                    }
                    patch_code_item(&mut out, &code, &enc)?;
                    report.methods_optimized += 1;
                    report.code_units_before += original_units;
                    report.code_units_after += enc.active_units;
                    report.removed_self_moves += counts.self_moves;
                    report.simplified_identities += counts.identities;
                    report.folded_arithmetic += counts.folded;
                    report.removed_unreachable += counts.unreachable;
                    report.methods.push(MethodReport {
                        removed_self_moves: counts.self_moves,
                        simplified_identities: counts.identities,
                        folded_arithmetic: counts.folded,
                        removed_unreachable: counts.unreachable,
                        ..base_report(true, enc.active_units, None)
                    });
                }
                Ok(None) => {
                    report.code_units_before += original_units;
                    report.code_units_after += original_units;
                    report.methods.push(base_report(
                        false,
                        original_units,
                        Some("no profitable in-place transformation".into()),
                    ));
                }
                Err(e) => {
                    report.code_units_before += original_units;
                    report.code_units_after += original_units;
                    report
                        .methods
                        .push(base_report(false, original_units, Some(e.to_string())));
                }
            }
        }
    }

    checksums(&mut out);
    // Fail closed: the full output must pass the complete strict verifier.
    verify_dex(
        &out,
        &VerifyOptions {
            strict: true,
            deny_runtime_bugs: options.deny_runtime_bugs,
        },
    )?;
    report.elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok((out, report))
}

fn optimize_one(
    dex: &DexFile<'_>,
    code: &CodeItem,
    input: &[u8],
    method_idx: u32,
    access_flags: u32,
    options: &OptimizeOptions,
) -> Result<Option<OptimizedMethod>> {
    if code.insns.is_empty() {
        return Ok(None);
    }
    let ir = MethodIr::parse(code, |idx| (idx as usize) < dex.type_ids.len())?;
    let mut current = ir.nodes.clone();
    let mut total = PassCounts {
        self_moves: 0,
        identities: 0,
        folded: 0,
        unreachable: 0,
        changed: false,
    };

    for _ in 0..options.max_passes.max(1) {
        let mut protected: HashSet<u32> = HashSet::new();
        for h in &code.handlers {
            for &(_, a) in &h.typed {
                protected.insert(a);
            }
            if let Some(a) = h.catch_all {
                protected.insert(a);
            }
        }
        for tr in &code.tries {
            protected.insert(tr.start_addr);
        }
        for n in &current {
            if let NodeKind::Branch { target_old, .. } = &n.kind {
                protected.insert(*target_old);
            }
        }

        let mut changed_pass = false;

        // 1. Self-move elimination (single, wide, and object forms).
        current.retain(|n| {
            if let Some(u) = n.as_raw() {
                let op = (u[0] & 0xff) as u8;
                if matches!(op, 0x01 | 0x02 | 0x04 | 0x05 | 0x07 | 0x08) {
                    let a = if matches!(op, 0x02 | 0x05 | 0x08) {
                        (u[0] >> 8) & 0xff
                    } else {
                        (u[0] >> 8) & 0x0f
                    };
                    let b = if matches!(op, 0x02 | 0x05 | 0x08) {
                        u[1]
                    } else {
                        (u[0] >> 12) & 0xf
                    };
                    if a == b {
                        total.self_moves += 1;
                        total.changed = true;
                        changed_pass = true;
                        return false;
                    }
                }
            }
            true
        });

        // 2. Literal identities valid on every incoming edge.
        for n in &mut current {
            if let NodeKind::Raw(u) = &n.kind {
                if let Some(rep) = identity_move(u) {
                    n.kind = NodeKind::Raw(rep);
                    total.identities += 1;
                    total.changed = true;
                    changed_pass = true;
                }
            }
        }

        // 3. Straight-line constant propagation for arithmetic and if-tests.
        // Retains preceding constant writes, never folds on protected addresses,
        // and never increases an instruction's encoded width.
        {
            let mut constants = HashMap::<u16, i32>::new();
            let mut to_remove = HashSet::new();
            let mut replacements: Vec<(usize, NodeKind)> = Vec::new();
            for (i, node) in current.iter().enumerate() {
                if protected.contains(&node.old_addr) {
                    constants.clear();
                }
                if let NodeKind::Branch {
                    op: bop,
                    target_old,
                    unit0,
                } = &node.kind
                {
                    if matches!(bop, 0x32..=0x3d) && !protected.contains(&node.old_addr) {
                        if let Some(is_taken) = eval_if_u0(*unit0, &constants) {
                            if is_taken {
                                replacements.push((
                                    i,
                                    NodeKind::Branch {
                                        unit0: 0x0029,
                                        op: 0x29,
                                        target_old: *target_old,
                                    },
                                ));
                                constants.clear();
                            } else {
                                to_remove.insert(i);
                            }
                            total.folded += 1;
                            total.changed = true;
                            changed_pass = true;
                        }
                    }
                    if matches!(bop, 0x28..=0x2a) {
                        constants.clear();
                    }
                    continue;
                }
                let Some(u) = node.as_raw() else {
                    constants.clear();
                    continue;
                };
                let op = (u[0] & 0xff) as u8;
                if let Some((dst, val)) = const_int_value(u) {
                    constants.remove(&dst);
                    constants.insert(dst, val);
                    continue;
                }
                if matches!(op, 0x01..=0x03 | 0x07..=0x09) {
                    let dst = if matches!(op, 0x02 | 0x08) {
                        (u[0] >> 8) & 0xff
                    } else {
                        (u[0] >> 8) & 0x0f
                    };
                    let src = if matches!(op, 0x02 | 0x08) {
                        u[1]
                    } else {
                        (u[0] >> 12) & 0xf
                    };
                    let saved = constants.get(&src).copied();
                    constants.remove(&dst);
                    if let Some(v) = saved.filter(|_| op <= 0x03) {
                        constants.insert(dst, v);
                    }
                    continue;
                }
                if let Some((src_reg, _)) = lit_operand(u) {
                    if !protected.contains(&node.old_addr) {
                        if let Some(&src_val) = constants.get(&src_reg) {
                            if let Some(value) = eval_int_lit(u, src_val) {
                                let dst = if (0xd0..=0xd7).contains(&op) {
                                    (u[0] >> 8) & 0x0f
                                } else {
                                    (u[0] >> 8) & 0xff
                                };
                                if let Some(folded) = encode_const_i32(dst, value) {
                                    if folded.len() <= u.len() {
                                        replacements.push((i, NodeKind::Raw(folded)));
                                        constants.remove(&dst);
                                        constants.insert(dst, value);
                                        total.folded += 1;
                                        total.changed = true;
                                        changed_pass = true;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                invalidate_block_consts(op, u, &mut constants);
            }
            for (i, kind) in replacements {
                current[i].kind = kind;
            }
            if !to_remove.is_empty() {
                let mut idx = 0usize;
                current.retain(|_| {
                    let keep = !to_remove.contains(&idx);
                    idx += 1;
                    keep
                });
            }
        }

        // 3b. Goto-chain threading.
        {
            let gotos: HashMap<u32, u32> = current
                .iter()
                .filter_map(|n| match &n.kind {
                    NodeKind::Branch {
                        op: 0x28..=0x2a,
                        target_old,
                        ..
                    } => Some((n.old_addr, *target_old)),
                    _ => None,
                })
                .collect();
            for n in &mut current {
                if let NodeKind::Branch { target_old, .. } = &mut n.kind {
                    let mut cur = *target_old;
                    for _ in 0..64 {
                        match gotos.get(&cur) {
                            Some(&next) if next != cur => cur = next,
                            _ => break,
                        }
                    }
                    if cur != *target_old {
                        *target_old = cur;
                        total.changed = true;
                        changed_pass = true;
                    }
                }
            }
        }

        // 4. CFG reachability elimination without cloning the instruction vector.
        let reachable = reachable_set_for_nodes(&current, code)?;
        let before_len = current.len();
        let mut idx = 0usize;
        current.retain(|n| {
            let keep = reachable[idx] || matches!(n.kind, NodeKind::Payload(_));
            idx += 1;
            keep
        });
        let removed = before_len - current.len();
        if removed > 0 {
            total.unreachable += removed;
            total.changed = true;
            changed_pass = true;
        }
        if !changed_pass {
            break;
        }
    }

    if !total.changed {
        return Ok(None);
    }
    let enc = ir.layout_and_encode(&current, code)?;
    let debug_patch = if code.debug_info_off != 0 {
        let program = read_debug_info(input, code.debug_info_off, code.registers_size)?;
        let bytes = program.encode(&enc.address_map, Some(program.byte_len))?;
        Some((code.debug_info_off as usize, bytes, program.byte_len))
    } else {
        None
    };

    // Pre-commit gate: verify candidate code and debug bytes before modifying out.
    let temp_code = standalone_code_bytes(code, &enc);
    let candidate_code = CodeItem::read(&temp_code, 0)?;
    let candidate_debug = if let Some((_, bytes, _)) = &debug_patch {
        let mut with_prefix = Vec::with_capacity(bytes.len() + 1);
        with_prefix.push(0);
        with_prefix.extend_from_slice(bytes);
        Some(read_debug_info(
            &with_prefix,
            1,
            candidate_code.registers_size,
        )?)
    } else {
        None
    };
    verify_code_item_rules(
        dex,
        method_idx,
        access_flags,
        &candidate_code,
        candidate_debug.as_ref(),
        options.deny_runtime_bugs,
    )?;

    Ok(Some((enc, debug_patch, total)))
}

fn identity_move(u: &[u16]) -> Option<Vec<u16>> {
    if u.len() != 2 {
        return None;
    }
    let op = (u[0] & 0xff) as u8;
    let (a, b, imm): (u16, u16, i32) = if (0xd0..=0xd7).contains(&op) {
        (
            (u[0] >> 8) & 0xf,
            (u[0] >> 12) & 0xf,
            i32::from(u[1] as i16),
        )
    } else if (0xd8..=0xe2).contains(&op) {
        (
            (u[0] >> 8) & 0xff,
            u[1] & 0xff,
            i32::from((u[1] >> 8) as u8 as i8),
        )
    } else {
        return None;
    };
    let rel = if (0xd0..=0xd7).contains(&op) {
        op - 0xd0
    } else {
        op - 0xd8
    };
    if matches!((rel, imm), (0, 0) | (5, -1) | (6, 0) | (7, 0) | (2, 1)) {
        if a < 16 && b < 16 {
            Some(vec![0x0001 | (a << 8) | (b << 12)])
        } else {
            Some(vec![0x0002 | (a << 8), b])
        }
    } else if rel == 1 && imm == 0 && a < 16 && b < 16 {
        Some(vec![0x007b | (a << 8) | (b << 12)])
    } else {
        None
    }
}

fn const_int_value(u: &[u16]) -> Option<(u16, i32)> {
    if u.is_empty() {
        return None;
    }
    match u[0] & 0xff {
        0x12 => {
            let raw = (u[0] >> 12) & 0xf;
            Some((
                (u[0] >> 8) & 0xf,
                if raw & 8 != 0 {
                    i32::from(raw) - 16
                } else {
                    i32::from(raw)
                },
            ))
        }
        0x13 if u.len() >= 2 => Some(((u[0] >> 8) & 0xff, i32::from(u[1] as i16))),
        0x14 if u.len() >= 3 => Some((
            (u[0] >> 8) & 0xff,
            i32::from_le_bytes([u[1] as u8, (u[1] >> 8) as u8, u[2] as u8, (u[2] >> 8) as u8]),
        )),
        0x15 if u.len() >= 2 => Some(((u[0] >> 8) & 0xff, i32::from(u[1]) << 16)),
        _ => None,
    }
}

fn lit_operand(u: &[u16]) -> Option<(u16, i32)> {
    if u.len() < 2 {
        return None;
    }
    match u[0] & 0xff {
        0xd0..=0xd7 => Some(((u[0] >> 12) & 0xf, i32::from(u[1] as i16))),
        0xd8..=0xe2 => Some((u[1] & 0xff, i32::from((u[1] >> 8) as u8 as i8))),
        _ => None,
    }
}

fn eval_int_lit(u: &[u16], src: i32) -> Option<i32> {
    if u.len() < 2 {
        return None;
    }
    let op = (u[0] & 0xff) as u8;
    let lit = if (0xd0..=0xd7).contains(&op) {
        i32::from(u[1] as i16)
    } else {
        i32::from((u[1] >> 8) as u8 as i8)
    };
    let rel = if (0xd0..=0xd7).contains(&op) {
        op - 0xd0
    } else {
        op - 0xd8
    };
    match rel {
        0 => Some(src.wrapping_add(lit)),
        1 => Some(lit.wrapping_sub(src)),
        2 => Some(src.wrapping_mul(lit)),
        3 if lit != 0 => Some(src.wrapping_div(lit)),
        4 if lit != 0 => Some(src.wrapping_rem(lit)),
        5 => Some(src & lit),
        6 => Some(src | lit),
        7 => Some(src ^ lit),
        8 if (0xd8..=0xe2).contains(&op) => Some(src.wrapping_shl((lit as u32) & 0x1f)),
        9 if (0xd8..=0xe2).contains(&op) => Some(src.wrapping_shr((lit as u32) & 0x1f)),
        10 if (0xd8..=0xe2).contains(&op) => Some(((src as u32) >> ((lit as u32) & 0x1f)) as i32),
        _ => None,
    }
}

fn encode_const_i32(dst: u16, value: i32) -> Option<Vec<u16>> {
    if dst < 16 && (-8..=7).contains(&value) {
        Some(vec![0x0012 | (dst << 8) | (((value as u16) & 0xf) << 12)])
    } else if dst < 256 && (i32::from(i16::MIN)..=i32::from(i16::MAX)).contains(&value) {
        Some(vec![0x0013 | (dst << 8), value as u16])
    } else {
        None
    }
}

fn eval_if_u0(u0: u16, constants: &HashMap<u16, i32>) -> Option<bool> {
    let op = (u0 & 0xff) as u8;
    match op {
        0x38..=0x3d => {
            let v = *constants.get(&((u0 >> 8) & 0xff))?;
            Some(match op {
                0x38 => v == 0,
                0x39 => v != 0,
                0x3a => v < 0,
                0x3b => v >= 0,
                0x3c => v > 0,
                _ => v <= 0,
            })
        }
        0x32..=0x37 => {
            let a = *constants.get(&((u0 >> 8) & 0xf))?;
            let b = *constants.get(&((u0 >> 12) & 0xf))?;
            Some(match op {
                0x32 => a == b,
                0x33 => a != b,
                0x34 => a < b,
                0x35 => a >= b,
                0x36 => a > b,
                _ => a <= b,
            })
        }
        _ => None,
    }
}

fn invalidate_block_consts(op: u8, u: &[u16], c: &mut HashMap<u16, i32>) {
    let na = (u[0] >> 8) & 0xf;
    let ba = (u[0] >> 8) & 0xff;
    match op {
        0x16..=0x19 => {
            c.remove(&ba);
            c.remove(&(ba + 1));
        }
        0x0a..=0x0d | 0x1b | 0x1c | 0x22 | 0x2d..=0x31 => {
            c.remove(&ba);
        }
        0x20 | 0x21 => {
            c.remove(&na);
        }
        0x52..=0x58 => {
            c.remove(&na);
            if op == 0x53 {
                c.remove(&(na + 1));
            }
        }
        0x60..=0x66 => {
            c.remove(&ba);
            if op == 0x61 {
                c.remove(&(ba + 1));
            }
        }
        0x7b..=0x8f => {
            let wide = matches!(
                op,
                0x7d | 0x7e | 0x80 | 0x81 | 0x83 | 0x86 | 0x88 | 0x89 | 0x8b
            );
            c.remove(&na);
            if wide {
                c.remove(&(na + 1));
            }
        }
        0x90..=0xaf => {
            let wide = (0x9b..=0xa5).contains(&op) || (0xab..=0xaf).contains(&op);
            c.remove(&ba);
            if wide {
                c.remove(&(ba + 1));
            }
        }
        0xb0..=0xcf => {
            let wide = (0xbb..=0xc5).contains(&op) || (0xcb..=0xcf).contains(&op);
            c.remove(&na);
            if wide {
                c.remove(&(na + 1));
            }
        }
        0xd0..=0xd7 => {
            c.remove(&na);
        }
        0xd8..=0xe2 => {
            c.remove(&ba);
        }
        0x0e..=0x11
        | 0x26..=0x2c
        | 0x4b..=0x51
        | 0x59..=0x5f
        | 0x67..=0x72
        | 0x74..=0x78
        | 0xfa..=0xfd => {}
        _ => c.clear(),
    }
}
