// SPDX-License-Identifier: GPL-3.0-only
//! Definite-only bytecode bug proofs rejected by `--deny-runtime-bugs`.
//!
//! Facts are cleared at every branch, switch, handler, and try entry, so a report
//! only fires when the condition holds on every execution of the current block.

use crate::dex::CodeItem;
use crate::error::{Error, Result};
use crate::ir::MethodIr;
use std::collections::HashMap;

pub fn check_runtime_bugs(code: &CodeItem, ir: &MethodIr, method_idx: u32) -> Result<()> {
    let mut reset_points = ir.entry_points.clone();
    for tr in &code.tries {
        reset_points.insert(tr.start_addr);
    }

    let mut constants: HashMap<u16, i32> = HashMap::new();
    let mut arrays: HashMap<u16, i64> = HashMap::new();

    for node in &ir.nodes {
        let pc = node.old_addr;
        if reset_points.contains(&pc) {
            constants.clear();
            arrays.clear();
        }
        let Some(u) = node.as_raw() else { continue };
        let op = (u[0] & 0xff) as u8;

        match op {
            0x12..=0x15 => {
                if let Some((dst, val)) = read_const(u) {
                    constants.remove(&dst);
                    arrays.remove(&dst);
                    constants.insert(dst, val);
                }
                continue;
            }
            0x01..=0x03 | 0x07..=0x09 => {
                let dst = if matches!(op, 0x02 | 0x08) {
                    (u[0] >> 8) & 0xff
                } else {
                    (u[0] >> 8) & 0x0f
                };
                let src = if op == 0x02 || op == 0x08 {
                    u[1]
                } else {
                    (u[0] >> 12) & 0xf
                };
                let saved_const = constants.get(&src).copied();
                let saved_len = arrays.get(&src).copied();
                constants.remove(&dst);
                arrays.remove(&dst);
                if matches!(op, 0x01..=0x03) {
                    if let Some(v) = saved_const {
                        constants.insert(dst, v);
                    }
                }
                if let Some(len) = saved_len {
                    arrays.insert(dst, len);
                }
                continue;
            }
            0x0a | 0x0c | 0x0d => {
                let dst = (u[0] >> 8) & 0xff;
                constants.remove(&dst);
                arrays.remove(&dst);
                continue;
            }
            0x23 => {
                let dst = (u[0] >> 8) & 0x0f;
                let size_reg = (u[0] >> 12) & 0x0f;
                if let Some(&len) = constants.get(&size_reg) {
                    if len < 0 {
                        return Err(Error::verify("E2002", format!("method {method_idx:#x} at {pc:#x}: provably negative array size {len}")));
                    }
                    constants.remove(&dst);
                    arrays.insert(dst, i64::from(len));
                    continue;
                }
            }
            0x44..=0x51 => {
                let array_reg = u[1] & 0xff;
                let index_reg = u[1] >> 8;
                if let (Some(&len), Some(&idx)) =
                    (arrays.get(&array_reg), constants.get(&index_reg))
                {
                    if idx < 0 || i64::from(idx) >= len {
                        return Err(Error::verify("E2003", format!("method {method_idx:#x} at {pc:#x}: provably out-of-bounds array access index {idx} for length {len}")));
                    }
                }
                if op <= 0x4a {
                    let dst = (u[0] >> 8) & 0xff;
                    constants.remove(&dst);
                    arrays.remove(&dst);
                }
                continue;
            }
            0x93 | 0x94 => {
                if constants.get(&(u[1] >> 8)) == Some(&0) {
                    return Err(Error::verify(
                        "E2001",
                        format!(
                            "method {method_idx:#x} at {pc:#x}: provable {} by zero",
                            if op == 0x93 {
                                "integer division"
                            } else {
                                "remainder"
                            }
                        ),
                    ));
                }
            }
            0xb3 | 0xb4 => {
                if constants.get(&((u[0] >> 12) & 0xf)) == Some(&0) {
                    return Err(Error::verify(
                        "E2001",
                        format!(
                            "method {method_idx:#x} at {pc:#x}: provable {} by zero",
                            if op == 0xb3 {
                                "integer division"
                            } else {
                                "remainder"
                            }
                        ),
                    ));
                }
            }
            0xd3 | 0xd4 if i32::from(u[1] as i16) == 0 => {
                return Err(Error::verify(
                    "E2001",
                    format!(
                        "method {method_idx:#x} at {pc:#x}: literal {} by zero",
                        if op == 0xd3 { "division" } else { "remainder" }
                    ),
                ));
            }
            0xdb | 0xdc if ((u[1] >> 8) as u8 as i8) == 0 => {
                return Err(Error::verify(
                    "E2001",
                    format!(
                        "method {method_idx:#x} at {pc:#x}: literal {} by zero",
                        if op == 0xdb { "division" } else { "remainder" }
                    ),
                ));
            }
            _ => {}
        }

        invalidate_destination(op, u, &mut constants, &mut arrays);
        if matches!(op, 0x28..=0x2a | 0x0e..=0x11 | 0x27) {
            constants.clear();
            arrays.clear();
        }
    }
    Ok(())
}

fn read_const(u: &[u16]) -> Option<(u16, i32)> {
    match u.first().map(|x| x & 0xff)? {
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

fn invalidate_destination(
    op: u8,
    u: &[u16],
    constants: &mut HashMap<u16, i32>,
    arrays: &mut HashMap<u16, i64>,
) {
    let na = (u[0] >> 8) & 0xf;
    let ba = (u[0] >> 8) & 0xff;
    let pair = |r: u16, c: &mut HashMap<u16, i32>, a: &mut HashMap<u16, i64>| {
        c.remove(&r);
        c.remove(&(r + 1));
        a.remove(&r);
        a.remove(&(r + 1));
    };
    match op {
        0x16..=0x19 => pair(ba, constants, arrays),
        0x0a..=0x0d | 0x1b | 0x1c | 0x22 => {
            constants.remove(&ba);
            arrays.remove(&ba);
        }
        0x20 | 0x21 => {
            constants.remove(&na);
            arrays.remove(&na);
        }
        0x52..=0x58 => {
            constants.remove(&na);
            arrays.remove(&na);
            if op == 0x53 {
                constants.remove(&(na + 1));
                arrays.remove(&(na + 1));
            }
        }
        0x60..=0x66 => {
            constants.remove(&ba);
            arrays.remove(&ba);
            if op == 0x61 {
                constants.remove(&(ba + 1));
                arrays.remove(&(ba + 1));
            }
        }
        0x7b..=0x8f => {
            let wide = matches!(
                op,
                0x7d | 0x7e | 0x80 | 0x81 | 0x83 | 0x86 | 0x88 | 0x89 | 0x8b
            );
            constants.remove(&na);
            arrays.remove(&na);
            if wide {
                constants.remove(&(na + 1));
                arrays.remove(&(na + 1));
            }
        }
        0x90..=0xaf => {
            let wide = (0x9b..=0xa5).contains(&op) || (0xab..=0xaf).contains(&op);
            constants.remove(&ba);
            arrays.remove(&ba);
            if wide {
                constants.remove(&(ba + 1));
                arrays.remove(&(ba + 1));
            }
        }
        0xb0..=0xcf => {
            let wide = (0xbb..=0xc5).contains(&op) || (0xcb..=0xcf).contains(&op);
            constants.remove(&na);
            arrays.remove(&na);
            if wide {
                constants.remove(&(na + 1));
                arrays.remove(&(na + 1));
            }
        }
        0xd0..=0xd7 => {
            constants.remove(&na);
            arrays.remove(&na);
        }
        0xd8..=0xe2 => {
            constants.remove(&ba);
            arrays.remove(&ba);
        }
        0x0e..=0x11
        | 0x1f
        | 0x27..=0x2c
        | 0x4b..=0x51
        | 0x59..=0x5f
        | 0x67..=0x72
        | 0x74..=0x78
        | 0xfa..=0xfd => {}
        _ => {
            constants.clear();
            arrays.clear();
        }
    }
}
