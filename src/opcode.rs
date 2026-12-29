// SPDX-License-Identifier: GPL-3.0-only
// Generated from the official Android Dalvik bytecode specification.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    F10T,
    F10X,
    F11N,
    F11X,
    F12X,
    F20T,
    F21C,
    F21H,
    F21S,
    F21T,
    F22B,
    F22C,
    F22S,
    F22T,
    F22X,
    F23X,
    F30T,
    F31C,
    F31I,
    F31T,
    F32X,
    F35C,
    F3RC,
    F45CC,
    F4RCC,
    F51L,
}

impl Format {
    pub const fn width(self) -> u8 {
        match self {
            Format::F10T => 1,
            Format::F10X => 1,
            Format::F11N => 1,
            Format::F11X => 1,
            Format::F12X => 1,
            Format::F20T => 2,
            Format::F21C => 2,
            Format::F21H => 2,
            Format::F21S => 2,
            Format::F21T => 2,
            Format::F22B => 2,
            Format::F22C => 2,
            Format::F22S => 2,
            Format::F22T => 2,
            Format::F22X => 2,
            Format::F23X => 2,
            Format::F30T => 3,
            Format::F31C => 3,
            Format::F31I => 3,
            Format::F31T => 3,
            Format::F32X => 3,
            Format::F35C => 3,
            Format::F3RC => 3,
            Format::F45CC => 4,
            Format::F4RCC => 4,
            Format::F51L => 5,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OpcodeInfo {
    pub mnemonic: &'static str,
    pub format: Format,
    pub width: u8,
    pub valid: bool,
    /// Register operand kind: 0 = none, 1 = single-word register, 2 = register pair.
    pub a_reg: u8,
    pub b_reg: u8,
    pub c_reg: u8,
}

macro_rules! op {
    ($name:expr, $fmt:expr, $valid:expr, $a:expr, $b:expr, $c:expr) => {
        OpcodeInfo {
            mnemonic: $name,
            format: $fmt,
            width: $fmt.width(),
            valid: $valid,
            a_reg: $a,
            b_reg: $b,
            c_reg: $c,
        }
    };
}

pub static OPCODES: [OpcodeInfo; 256] = [
    op!("nop", Format::F10X, true, 0, 0, 0),              // 0x00
    op!("move", Format::F12X, true, 1, 1, 0),             // 0x01
    op!("move/from16", Format::F22X, true, 1, 1, 0),      // 0x02
    op!("move/16", Format::F32X, true, 1, 1, 0),          // 0x03
    op!("move-wide", Format::F12X, true, 2, 2, 0),        // 0x04
    op!("move-wide/from16", Format::F22X, true, 2, 2, 0), // 0x05
    op!("move-wide/16", Format::F32X, true, 2, 2, 0),     // 0x06
    op!("move-object", Format::F12X, true, 1, 1, 0),      // 0x07
    op!("move-object/from16", Format::F22X, true, 1, 1, 0), // 0x08
    op!("move-object/16", Format::F32X, true, 1, 1, 0),   // 0x09
    op!("move-result", Format::F11X, true, 1, 0, 0),      // 0x0a
    op!("move-result-wide", Format::F11X, true, 2, 0, 0), // 0x0b
    op!("move-result-object", Format::F11X, true, 1, 0, 0), // 0x0c
    op!("move-exception", Format::F11X, true, 1, 0, 0),   // 0x0d
    op!("return-void", Format::F10X, true, 0, 0, 0),      // 0x0e
    op!("return", Format::F11X, true, 1, 0, 0),           // 0x0f
    op!("return-wide", Format::F11X, true, 2, 0, 0),      // 0x10
    op!("return-object", Format::F11X, true, 1, 0, 0),    // 0x11
    op!("const/4", Format::F11N, true, 1, 0, 0),          // 0x12
    op!("const/16", Format::F21S, true, 1, 0, 0),         // 0x13
    op!("const", Format::F31I, true, 1, 0, 0),            // 0x14
    op!("const/high16", Format::F21H, true, 1, 0, 0),     // 0x15
    op!("const-wide/16", Format::F21S, true, 2, 0, 0),    // 0x16
    op!("const-wide/32", Format::F31I, true, 2, 0, 0),    // 0x17
    op!("const-wide", Format::F51L, true, 2, 0, 0),       // 0x18
    op!("const-wide/high16", Format::F21H, true, 2, 0, 0), // 0x19
    op!("const-string", Format::F21C, true, 1, 0, 0),     // 0x1a
    op!("const-string/jumbo", Format::F31C, true, 0, 0, 0), // 0x1b
    op!("const-class", Format::F21C, true, 1, 0, 0),      // 0x1c
    op!("monitor-enter", Format::F11X, true, 0, 0, 0),    // 0x1d
    op!("monitor-exit", Format::F11X, true, 0, 0, 0),     // 0x1e
    op!("check-cast", Format::F21C, true, 1, 0, 0),       // 0x1f
    op!("instance-of", Format::F22C, true, 1, 1, 0),      // 0x20
    op!("array-length", Format::F12X, true, 1, 1, 0),     // 0x21
    op!("new-instance", Format::F21C, true, 1, 0, 0),     // 0x22
    op!("new-array", Format::F22C, true, 1, 1, 0),        // 0x23
    op!("filled-new-array", Format::F35C, true, 0, 0, 0), // 0x24
    op!("filled-new-array/range", Format::F3RC, true, 0, 0, 0), // 0x25
    op!("fill-array-data", Format::F31T, true, 1, 0, 0),  // 0x26
    op!("throw", Format::F11X, true, 0, 0, 0),            // 0x27
    op!("goto", Format::F10T, true, 0, 0, 0),             // 0x28
    op!("goto/16", Format::F20T, true, 0, 0, 0),          // 0x29
    op!("goto/32", Format::F30T, true, 0, 0, 0),          // 0x2a
    op!("packed-switch", Format::F31T, true, 1, 0, 0),    // 0x2b
    op!("sparse-switch", Format::F31T, true, 1, 0, 0),    // 0x2c
    op!("cmpl-float", Format::F23X, true, 1, 1, 1),       // 0x2d
    op!("cmpg-float", Format::F23X, true, 1, 1, 1),       // 0x2e
    op!("cmpl-double", Format::F23X, true, 1, 2, 2),      // 0x2f
    op!("cmpg-double", Format::F23X, true, 1, 2, 2),      // 0x30
    op!("cmp-long", Format::F23X, true, 1, 2, 2),         // 0x31
    op!("if-eq", Format::F22T, true, 1, 1, 0),            // 0x32
    op!("if-ne", Format::F22T, true, 1, 1, 0),            // 0x33
    op!("if-lt", Format::F22T, true, 1, 1, 0),            // 0x34
    op!("if-ge", Format::F22T, true, 1, 1, 0),            // 0x35
    op!("if-gt", Format::F22T, true, 1, 1, 0),            // 0x36
    op!("if-le", Format::F22T, true, 1, 1, 0),            // 0x37
    op!("if-eqz", Format::F21T, true, 1, 0, 0),           // 0x38
    op!("if-nez", Format::F21T, true, 1, 0, 0),           // 0x39
    op!("if-ltz", Format::F21T, true, 1, 0, 0),           // 0x3a
    op!("if-gez", Format::F21T, true, 1, 0, 0),           // 0x3b
    op!("if-gtz", Format::F21T, true, 1, 0, 0),           // 0x3c
    op!("if-lez", Format::F21T, true, 1, 0, 0),           // 0x3d
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0x3e
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0x3f
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0x40
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0x41
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0x42
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0x43
    op!("aget", Format::F23X, true, 1, 1, 1),             // 0x44
    op!("aget-wide", Format::F23X, true, 2, 1, 1),        // 0x45
    op!("aget-object", Format::F23X, true, 1, 1, 1),      // 0x46
    op!("aget-boolean", Format::F23X, true, 1, 1, 1),     // 0x47
    op!("aget-byte", Format::F23X, true, 1, 1, 1),        // 0x48
    op!("aget-char", Format::F23X, true, 1, 1, 1),        // 0x49
    op!("aget-short", Format::F23X, true, 1, 1, 1),       // 0x4a
    op!("aput", Format::F23X, true, 1, 1, 1),             // 0x4b
    op!("aput-wide", Format::F23X, true, 2, 1, 1),        // 0x4c
    op!("aput-object", Format::F23X, true, 1, 1, 1),      // 0x4d
    op!("aput-boolean", Format::F23X, true, 1, 1, 1),     // 0x4e
    op!("aput-byte", Format::F23X, true, 1, 1, 1),        // 0x4f
    op!("aput-char", Format::F23X, true, 1, 1, 1),        // 0x50
    op!("aput-short", Format::F23X, true, 1, 1, 1),       // 0x51
    op!("iget", Format::F22C, true, 1, 1, 0),             // 0x52
    op!("iget-wide", Format::F22C, true, 2, 1, 0),        // 0x53
    op!("iget-object", Format::F22C, true, 1, 1, 0),      // 0x54
    op!("iget-boolean", Format::F22C, true, 1, 1, 0),     // 0x55
    op!("iget-byte", Format::F22C, true, 1, 1, 0),        // 0x56
    op!("iget-char", Format::F22C, true, 1, 1, 0),        // 0x57
    op!("iget-short", Format::F22C, true, 1, 1, 0),       // 0x58
    op!("iput", Format::F22C, true, 1, 1, 0),             // 0x59
    op!("iput-wide", Format::F22C, true, 2, 1, 0),        // 0x5a
    op!("iput-object", Format::F22C, true, 1, 1, 0),      // 0x5b
    op!("iput-boolean", Format::F22C, true, 1, 1, 0),     // 0x5c
    op!("iput-byte", Format::F22C, true, 1, 1, 0),        // 0x5d
    op!("iput-char", Format::F22C, true, 1, 1, 0),        // 0x5e
    op!("iput-short", Format::F22C, true, 1, 1, 0),       // 0x5f
    op!("sget", Format::F21C, true, 1, 0, 0),             // 0x60
    op!("sget-wide", Format::F21C, true, 2, 0, 0),        // 0x61
    op!("sget-object", Format::F21C, true, 1, 0, 0),      // 0x62
    op!("sget-boolean", Format::F21C, true, 1, 0, 0),     // 0x63
    op!("sget-byte", Format::F21C, true, 1, 0, 0),        // 0x64
    op!("sget-char", Format::F21C, true, 1, 0, 0),        // 0x65
    op!("sget-short", Format::F21C, true, 1, 0, 0),       // 0x66
    op!("sput", Format::F21C, true, 1, 0, 0),             // 0x67
    op!("sput-wide", Format::F21C, true, 2, 0, 0),        // 0x68
    op!("sput-object", Format::F21C, true, 1, 0, 0),      // 0x69
    op!("sput-boolean", Format::F21C, true, 1, 0, 0),     // 0x6a
    op!("sput-byte", Format::F21C, true, 1, 0, 0),        // 0x6b
    op!("sput-char", Format::F21C, true, 1, 0, 0),        // 0x6c
    op!("sput-short", Format::F21C, true, 1, 0, 0),       // 0x6d
    op!("invoke-virtual", Format::F35C, true, 0, 0, 0),   // 0x6e
    op!("invoke-super", Format::F35C, true, 0, 0, 0),     // 0x6f
    op!("invoke-direct", Format::F35C, true, 0, 0, 0),    // 0x70
    op!("invoke-static", Format::F35C, true, 0, 0, 0),    // 0x71
    op!("invoke-interface", Format::F35C, true, 0, 0, 0), // 0x72
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0x73
    op!("invoke-virtual/range", Format::F3RC, true, 0, 0, 0), // 0x74
    op!("invoke-super/range", Format::F3RC, true, 0, 0, 0), // 0x75
    op!("invoke-direct/range", Format::F3RC, true, 0, 0, 0), // 0x76
    op!("invoke-static/range", Format::F3RC, true, 0, 0, 0), // 0x77
    op!("invoke-interface/range", Format::F3RC, true, 0, 0, 0), // 0x78
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0x79
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0x7a
    op!("neg-int", Format::F12X, true, 1, 1, 0),          // 0x7b
    op!("not-int", Format::F12X, true, 1, 1, 0),          // 0x7c
    op!("neg-long", Format::F12X, true, 2, 2, 0),         // 0x7d
    op!("not-long", Format::F12X, true, 2, 2, 0),         // 0x7e
    op!("neg-float", Format::F12X, true, 1, 1, 0),        // 0x7f
    op!("neg-double", Format::F12X, true, 2, 2, 0),       // 0x80
    op!("int-to-long", Format::F12X, true, 2, 1, 0),      // 0x81
    op!("int-to-float", Format::F12X, true, 1, 1, 0),     // 0x82
    op!("int-to-double", Format::F12X, true, 2, 1, 0),    // 0x83
    op!("long-to-int", Format::F12X, true, 1, 2, 0),      // 0x84
    op!("long-to-float", Format::F12X, true, 1, 2, 0),    // 0x85
    op!("long-to-double", Format::F12X, true, 2, 2, 0),   // 0x86
    op!("float-to-int", Format::F12X, true, 1, 1, 0),     // 0x87
    op!("float-to-long", Format::F12X, true, 2, 1, 0),    // 0x88
    op!("float-to-double", Format::F12X, true, 2, 1, 0),  // 0x89
    op!("double-to-int", Format::F12X, true, 1, 2, 0),    // 0x8a
    op!("double-to-long", Format::F12X, true, 2, 2, 0),   // 0x8b
    op!("double-to-float", Format::F12X, true, 1, 2, 0),  // 0x8c
    op!("int-to-byte", Format::F12X, true, 1, 1, 0),      // 0x8d
    op!("int-to-char", Format::F12X, true, 1, 1, 0),      // 0x8e
    op!("int-to-short", Format::F12X, true, 1, 1, 0),     // 0x8f
    op!("add-int", Format::F23X, true, 1, 1, 1),          // 0x90
    op!("sub-int", Format::F23X, true, 1, 1, 1),          // 0x91
    op!("mul-int", Format::F23X, true, 1, 1, 1),          // 0x92
    op!("div-int", Format::F23X, true, 1, 1, 1),          // 0x93
    op!("rem-int", Format::F23X, true, 1, 1, 1),          // 0x94
    op!("and-int", Format::F23X, true, 1, 1, 1),          // 0x95
    op!("or-int", Format::F23X, true, 1, 1, 1),           // 0x96
    op!("xor-int", Format::F23X, true, 1, 1, 1),          // 0x97
    op!("shl-int", Format::F23X, true, 1, 1, 1),          // 0x98
    op!("shr-int", Format::F23X, true, 1, 1, 1),          // 0x99
    op!("ushr-int", Format::F23X, true, 1, 1, 1),         // 0x9a
    op!("add-long", Format::F23X, true, 2, 2, 2),         // 0x9b
    op!("sub-long", Format::F23X, true, 2, 2, 2),         // 0x9c
    op!("mul-long", Format::F23X, true, 2, 2, 2),         // 0x9d
    op!("div-long", Format::F23X, true, 2, 2, 2),         // 0x9e
    op!("rem-long", Format::F23X, true, 2, 2, 2),         // 0x9f
    op!("and-long", Format::F23X, true, 2, 2, 2),         // 0xa0
    op!("or-long", Format::F23X, true, 2, 2, 2),          // 0xa1
    op!("xor-long", Format::F23X, true, 2, 2, 2),         // 0xa2
    op!("shl-long", Format::F23X, true, 2, 2, 1),         // 0xa3
    op!("shr-long", Format::F23X, true, 2, 2, 1),         // 0xa4
    op!("ushr-long", Format::F23X, true, 2, 2, 1),        // 0xa5
    op!("add-float", Format::F23X, true, 1, 1, 1),        // 0xa6
    op!("sub-float", Format::F23X, true, 1, 1, 1),        // 0xa7
    op!("mul-float", Format::F23X, true, 1, 1, 1),        // 0xa8
    op!("div-float", Format::F23X, true, 1, 1, 1),        // 0xa9
    op!("rem-float", Format::F23X, true, 1, 1, 1),        // 0xaa
    op!("add-double", Format::F23X, true, 2, 2, 2),       // 0xab
    op!("sub-double", Format::F23X, true, 2, 2, 2),       // 0xac
    op!("mul-double", Format::F23X, true, 2, 2, 2),       // 0xad
    op!("div-double", Format::F23X, true, 2, 2, 2),       // 0xae
    op!("rem-double", Format::F23X, true, 2, 2, 2),       // 0xaf
    op!("add-int/2addr", Format::F12X, true, 1, 1, 0),    // 0xb0
    op!("sub-int/2addr", Format::F12X, true, 1, 1, 0),    // 0xb1
    op!("mul-int/2addr", Format::F12X, true, 1, 1, 0),    // 0xb2
    op!("div-int/2addr", Format::F12X, true, 1, 1, 0),    // 0xb3
    op!("rem-int/2addr", Format::F12X, true, 1, 1, 0),    // 0xb4
    op!("and-int/2addr", Format::F12X, true, 1, 1, 0),    // 0xb5
    op!("or-int/2addr", Format::F12X, true, 1, 1, 0),     // 0xb6
    op!("xor-int/2addr", Format::F12X, true, 1, 1, 0),    // 0xb7
    op!("shl-int/2addr", Format::F12X, true, 1, 1, 0),    // 0xb8
    op!("shr-int/2addr", Format::F12X, true, 1, 1, 0),    // 0xb9
    op!("ushr-int/2addr", Format::F12X, true, 1, 1, 0),   // 0xba
    op!("add-long/2addr", Format::F12X, true, 2, 2, 0),   // 0xbb
    op!("sub-long/2addr", Format::F12X, true, 2, 2, 0),   // 0xbc
    op!("mul-long/2addr", Format::F12X, true, 2, 2, 0),   // 0xbd
    op!("div-long/2addr", Format::F12X, true, 2, 2, 0),   // 0xbe
    op!("rem-long/2addr", Format::F12X, true, 2, 2, 0),   // 0xbf
    op!("and-long/2addr", Format::F12X, true, 2, 2, 0),   // 0xc0
    op!("or-long/2addr", Format::F12X, true, 2, 2, 0),    // 0xc1
    op!("xor-long/2addr", Format::F12X, true, 2, 2, 0),   // 0xc2
    op!("shl-long/2addr", Format::F12X, true, 2, 1, 0),   // 0xc3
    op!("shr-long/2addr", Format::F12X, true, 2, 1, 0),   // 0xc4
    op!("ushr-long/2addr", Format::F12X, true, 2, 1, 0),  // 0xc5
    op!("add-float/2addr", Format::F12X, true, 1, 1, 0),  // 0xc6
    op!("sub-float/2addr", Format::F12X, true, 1, 1, 0),  // 0xc7
    op!("mul-float/2addr", Format::F12X, true, 1, 1, 0),  // 0xc8
    op!("div-float/2addr", Format::F12X, true, 1, 1, 0),  // 0xc9
    op!("rem-float/2addr", Format::F12X, true, 1, 1, 0),  // 0xca
    op!("add-double/2addr", Format::F12X, true, 2, 2, 0), // 0xcb
    op!("sub-double/2addr", Format::F12X, true, 2, 2, 0), // 0xcc
    op!("mul-double/2addr", Format::F12X, true, 2, 2, 0), // 0xcd
    op!("div-double/2addr", Format::F12X, true, 2, 2, 0), // 0xce
    op!("rem-double/2addr", Format::F12X, true, 2, 2, 0), // 0xcf
    op!("add-int/lit16", Format::F22S, true, 1, 1, 0),    // 0xd0
    op!("rsub-int", Format::F22S, true, 1, 1, 0),         // 0xd1
    op!("mul-int/lit16", Format::F22S, true, 1, 1, 0),    // 0xd2
    op!("div-int/lit16", Format::F22S, true, 1, 1, 0),    // 0xd3
    op!("rem-int/lit16", Format::F22S, true, 1, 1, 0),    // 0xd4
    op!("and-int/lit16", Format::F22S, true, 1, 1, 0),    // 0xd5
    op!("or-int/lit16", Format::F22S, true, 1, 1, 0),     // 0xd6
    op!("xor-int/lit16", Format::F22S, true, 1, 1, 0),    // 0xd7
    op!("add-int/lit8", Format::F22B, true, 1, 1, 0),     // 0xd8
    op!("rsub-int/lit8", Format::F22B, true, 1, 1, 0),    // 0xd9
    op!("mul-int/lit8", Format::F22B, true, 1, 1, 0),     // 0xda
    op!("div-int/lit8", Format::F22B, true, 1, 1, 0),     // 0xdb
    op!("rem-int/lit8", Format::F22B, true, 1, 1, 0),     // 0xdc
    op!("and-int/lit8", Format::F22B, true, 1, 1, 0),     // 0xdd
    op!("or-int/lit8", Format::F22B, true, 1, 1, 0),      // 0xde
    op!("xor-int/lit8", Format::F22B, true, 1, 1, 0),     // 0xdf
    op!("shl-int/lit8", Format::F22B, true, 1, 1, 0),     // 0xe0
    op!("shr-int/lit8", Format::F22B, true, 1, 1, 0),     // 0xe1
    op!("ushr-int/lit8", Format::F22B, true, 1, 1, 0),    // 0xe2
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xe3
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xe4
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xe5
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xe6
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xe7
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xe8
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xe9
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xea
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xeb
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xec
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xed
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xee
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xef
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xf0
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xf1
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xf2
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xf3
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xf4
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xf5
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xf6
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xf7
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xf8
    op!("(unused)", Format::F10X, false, 0, 0, 0),        // 0xf9
    op!("invoke-polymorphic", Format::F45CC, true, 0, 0, 0), // 0xfa
    op!("invoke-polymorphic/range", Format::F4RCC, true, 0, 0, 0), // 0xfb
    op!("invoke-custom", Format::F35C, true, 0, 0, 0),    // 0xfc
    op!("invoke-custom/range", Format::F3RC, true, 0, 0, 0), // 0xfd
    op!("const-method-handle", Format::F21C, true, 1, 0, 0), // 0xfe
    op!("const-method-type", Format::F21C, true, 1, 0, 0), // 0xff
];

#[inline]
pub fn info(op: u8) -> &'static OpcodeInfo {
    &OPCODES[op as usize]
}
