// SPDX-License-Identifier: GPL-3.0-only
//! DEX debug_info_item state-machine parser and lossless address remapper.

use crate::dex::{write_sleb, write_uleb, Cursor, NO_INDEX};
use crate::error::{Error, Result};
use crate::ir::AddressMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebugEvent {
    Position {
        line: i32,
        prologue_end: bool,
        epilogue_begin: bool,
        source_file: u32,
    },
    StartLocal {
        reg: u32,
        name_idx: u32,
        type_idx: u32,
        sig_idx: u32,
    },
    EndLocal {
        reg: u32,
    },
    RestartLocal {
        reg: u32,
    },
}

#[derive(Debug, Clone)]
pub struct DebugProgram {
    pub line_start: u32,
    pub param_names: Vec<u32>,
    pub events: Vec<DebugEvent>,
    pub event_addresses: Vec<u32>,
    pub byte_len: usize,
}

pub fn read_debug_info(bytes: &[u8], off: u32, registers_size: u16) -> Result<DebugProgram> {
    let start = off as usize;
    let slice = bytes
        .get(start..)
        .ok_or_else(|| Error::format(start, "debug_info_off outside file"))?;
    let mut c = Cursor::new(slice, start);
    let line_start = c.uleb()?;
    if line_start < 1 {
        return Err(Error::verify("E1301", "debug_info line_start must be >= 1"));
    }
    let param_count = c.uleb()? as usize;
    if param_count > c.remaining() {
        return Err(Error::format(
            start,
            "debug parameter name count exceeds bytes",
        ));
    }
    let mut param_names = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        param_names.push(c.uleb_p1()?);
    }

    let mut addr = 0u32;
    let mut line = i64::from(line_start);
    let mut prologue_end = false;
    let mut epilogue_begin = false;
    let mut source_file = NO_INDEX;
    let mut events = Vec::new();
    let mut event_addresses = Vec::new();

    loop {
        if c.remaining() == 0 {
            return Err(Error::format(
                c.abs(),
                "debug_info sequence has no DBG_END_SEQUENCE",
            ));
        }
        let op = c.u8()?;
        match op {
            0x00 => {
                return Ok(DebugProgram {
                    line_start,
                    param_names,
                    events,
                    event_addresses,
                    byte_len: c.pos,
                })
            }
            0x01 => {
                addr = addr
                    .checked_add(c.uleb()?)
                    .ok_or_else(|| Error::format(c.abs(), "debug address overflow"))?
            }
            0x02 => {
                line += i64::from(c.sleb()?);
                if !(1..=i64::from(i32::MAX)).contains(&line) {
                    return Err(Error::verify("E1301", "debug line register out of range"));
                }
            }
            0x03 | 0x04 => {
                let reg = c.uleb()?;
                let name_idx = c.uleb_p1()?;
                let type_idx = c.uleb_p1()?;
                let sig_idx = if op == 0x04 { c.uleb_p1()? } else { NO_INDEX };
                if reg >= u32::from(registers_size) {
                    return Err(Error::verify(
                        "E1302",
                        "debug local register >= registers_size",
                    ));
                }
                event_addresses.push(addr);
                events.push(DebugEvent::StartLocal {
                    reg,
                    name_idx,
                    type_idx,
                    sig_idx,
                });
            }
            0x05 => {
                let reg = c.uleb()?;
                if reg >= u32::from(registers_size) {
                    return Err(Error::verify(
                        "E1302",
                        "debug end-local register >= registers_size",
                    ));
                }
                event_addresses.push(addr);
                events.push(DebugEvent::EndLocal { reg });
            }
            0x06 => {
                let reg = c.uleb()?;
                if reg >= u32::from(registers_size) {
                    return Err(Error::verify(
                        "E1302",
                        "debug restart-local register >= registers_size",
                    ));
                }
                event_addresses.push(addr);
                events.push(DebugEvent::RestartLocal { reg });
            }
            0x07 => prologue_end = true,
            0x08 => epilogue_begin = true,
            0x09 => source_file = c.uleb_p1()?,
            0x0a..=0xff => {
                let adjusted = u32::from(op - 0x0a);
                addr = addr
                    .checked_add(adjusted / 15)
                    .ok_or_else(|| Error::format(c.abs(), "debug address overflow"))?;
                line += i64::from(-4 + (adjusted % 15) as i32);
                if !(1..=i64::from(i32::MAX)).contains(&line) {
                    return Err(Error::verify("E1301", "debug line register out of range"));
                }
                event_addresses.push(addr);
                events.push(DebugEvent::Position {
                    line: line as i32,
                    prologue_end,
                    epilogue_begin,
                    source_file,
                });
                prologue_end = false;
                epilogue_begin = false;
            }
        }
    }
}

impl DebugProgram {
    pub fn encode(&self, map: &AddressMap, exact_len: Option<usize>) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.byte_len);
        write_uleb(self.line_start, &mut out);
        write_uleb(self.param_names.len() as u32, &mut out);
        for &p in &self.param_names {
            let raw = if p == NO_INDEX {
                0
            } else {
                p.checked_add(1)
                    .ok_or_else(|| Error::verify("E1304", "uleb128p1 overflow"))?
            };
            write_uleb(raw, &mut out);
        }
        let mut cur_addr = 0u32;
        let mut cur_line = i64::from(self.line_start);
        let mut cur_file = NO_INDEX;

        for (ev, &old_addr) in self.events.iter().zip(&self.event_addresses) {
            let new_addr = map.map(old_addr);
            if new_addr < cur_addr || new_addr > map.new_insns_size {
                return Err(Error::verify(
                    "E1304",
                    "debug event addresses are not monotonic or exceed code size",
                ));
            }
            let mut addr_diff = new_addr - cur_addr;
            match ev {
                DebugEvent::Position {
                    line,
                    prologue_end,
                    epilogue_begin,
                    source_file,
                } => {
                    if *source_file != cur_file {
                        out.push(0x09);
                        write_uleb_p1(*source_file, &mut out)?;
                        cur_file = *source_file;
                    }
                    let mut line_diff = i64::from(*line) - cur_line;
                    if *prologue_end {
                        out.push(0x07);
                    }
                    if *epilogue_begin {
                        out.push(0x08);
                    }
                    if !(-4..=10).contains(&line_diff)
                        || addr_diff * 15 + (line_diff + 4) as u32 > 245
                    {
                        if !(-4..=10).contains(&line_diff) {
                            out.push(0x02);
                            write_sleb(
                                i32::try_from(line_diff)
                                    .map_err(|_| Error::verify("E1304", "line diff overflow"))?,
                                &mut out,
                            );
                            line_diff = 0;
                        }
                        if addr_diff * 15 + (line_diff + 4) as u32 > 245 {
                            out.push(0x01);
                            write_uleb(addr_diff, &mut out);
                            addr_diff = 0;
                        }
                    }
                    let special = 0x0a + (addr_diff * 15) as u8 + (line_diff as i32 + 4) as u8;
                    out.push(special);
                    cur_addr = new_addr;
                    cur_line = i64::from(*line);
                }
                _ => {
                    if addr_diff != 0 {
                        out.push(0x01);
                        write_uleb(addr_diff, &mut out);
                        cur_addr = new_addr;
                    }
                }
            }
            match ev {
                DebugEvent::Position { .. } => {}
                DebugEvent::StartLocal {
                    reg,
                    name_idx,
                    type_idx,
                    sig_idx,
                } => {
                    if *sig_idx != NO_INDEX {
                        out.push(0x04);
                        write_uleb(*reg, &mut out);
                        write_uleb_p1(*name_idx, &mut out)?;
                        write_uleb_p1(*type_idx, &mut out)?;
                        write_uleb_p1(*sig_idx, &mut out)?;
                    } else {
                        out.push(0x03);
                        write_uleb(*reg, &mut out);
                        write_uleb_p1(*name_idx, &mut out)?;
                        write_uleb_p1(*type_idx, &mut out)?;
                    }
                }
                DebugEvent::EndLocal { reg } => {
                    out.push(0x05);
                    write_uleb(*reg, &mut out);
                }
                DebugEvent::RestartLocal { reg } => {
                    out.push(0x06);
                    write_uleb(*reg, &mut out);
                }
            }
        }

        if let Some(target) = exact_len {
            let body_now = out.len() + 1;
            if body_now > target {
                return Err(Error::verify(
                    "E1305",
                    "remapped debug_info exceeds its original slot",
                ));
            }
            let mut pad = target - body_now;
            while pad >= 2 {
                if pad == 3 {
                    out.extend_from_slice(&[0x02, 0xc0, 0x00]);
                    pad -= 3;
                } else {
                    out.extend_from_slice(&[0x01, 0x00]);
                    pad -= 2;
                }
            }
            if pad != 0 {
                return Err(Error::verify(
                    "E1305",
                    "could not pad debug_info to exact byte length",
                ));
            }
        }
        out.push(0x00);
        Ok(out)
    }
}

fn write_uleb_p1(value: u32, out: &mut Vec<u8>) -> Result<()> {
    let raw = if value == NO_INDEX {
        0
    } else {
        value
            .checked_add(1)
            .ok_or_else(|| Error::verify("E1304", "uleb128p1 overflow"))?
    };
    write_uleb(raw, out);
    Ok(())
}
