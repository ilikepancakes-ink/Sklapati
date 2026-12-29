// SPDX-License-Identifier: GPL-3.0-only

use crate::dex::{CatchHandler, CodeItem, DexFile, TryItem};
use crate::opt::{optimize_dex, OptimizeOptions};
use crate::pipeline::{run_task_graph, TaskSpec};
use crate::test_support::{build_dex, TestMethod};
use crate::verify::{checksums, verify_dex, VerifyOptions};
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn range(&mut self, n: usize) -> usize {
        (self.next() % (n as u64)) as usize
    }
}

fn code_off_of(dex_bytes: &[u8], method_name: &str) -> usize {
    let dex = DexFile::parse(dex_bytes).unwrap();
    for (_, ms) in dex.check_all_class_methods().unwrap() {
        for m in ms {
            let mid = dex.method_ids[m.method_idx as usize];
            if dex.string_lossy(mid.name_idx).unwrap() == method_name {
                return m.code_off as usize;
            }
        }
    }
    panic!("method {method_name} not found");
}

fn const4(dst: u16, val: i16) -> u16 {
    0x0012 | (dst << 8) | (((val as u16) & 0xf) << 12)
}
fn const16(dst: u16, val: i16) -> Vec<u16> {
    vec![0x0013 | (dst << 8), val as u16]
}

#[test]
fn non_adjacent_folds_moves_identities_and_branches_are_sound() {
    let mut v = Vec::new();
    v.push(const4(0, 3));
    v.push(0x1101); // move v1, v1
    v.extend_from_slice(&[0x02d8, 0x0400]); // add-int/lit8 v2, v0, #4
    v.extend_from_slice(&[0x03d8, 0x0002]); // add-int/lit8 v3, v2, #0
    v.extend_from_slice(&[0x0029, 0x0004]); // goto/16 -> 10
    v.extend_from_slice(&[0x007b, 0x007b]); // unreachable neg-int
    v.push(const4(4, 0));
    v.extend_from_slice(&[0x0038, 0x0003]); // if-eqz v4, +3 -> 14
    v.push(0x030f); // return v3
    v.push(0x020f); // return v2

    let built = build_dex(&[TestMethod::static_int("fold", 12, v)]);
    verify_dex(&built.bytes, &VerifyOptions::default()).unwrap();
    let (out, rep) = optimize_dex(&built.bytes, &OptimizeOptions::default()).unwrap();
    assert!(rep.methods_optimized >= 1);
    verify_dex(&out, &VerifyOptions::default()).unwrap();
    let off = code_off_of(&built.bytes, "fold");
    let c0 = CodeItem::read(&built.bytes, off).unwrap();
    let c1 = CodeItem::read(&out, off).unwrap();
    assert_eq!(c1.insns_size(), c0.insns_size());
    for a in -1000..1000 {
        for b in [-1, 0, 1, 42, i32::MAX, i32::MIN] {
            assert_eq!(sim_int(&c0, [a, b]), sim_int(&c1, [a, b]));
        }
    }
    assert_ne!(c0.insns, c1.insns);
}

#[test]
fn differential_random_programs_match_original_semantics() {
    let mut rng = Rng(0x123456789abcdef);
    let mut total_methods = 0usize;
    let mut ever_shrank_active = false;
    for batch in 0..80 {
        let mut methods = Vec::new();
        for k in 0..10 {
            methods.push(TestMethod::static_int(
                &format!("b{batch:02}m{k:02}"),
                12,
                random_program(&mut rng),
            ));
        }
        let built = build_dex(&methods);
        verify_dex(&built.bytes, &VerifyOptions::default()).unwrap();
        let (out, rep) = optimize_dex(&built.bytes, &OptimizeOptions::default()).unwrap();
        if rep.code_units_after < rep.code_units_before {
            ever_shrank_active = true;
        }
        verify_dex(&out, &VerifyOptions::default()).unwrap();
        for m in &methods {
            let off = code_off_of(&built.bytes, &m.name);
            let orig = CodeItem::read(&built.bytes, off).unwrap();
            let opt = CodeItem::read(&out, off).unwrap();
            for _ in 0..80 {
                let args = [rng.next() as i32, rng.next() as i32];
                assert_eq!(
                    sim_int(&orig, args),
                    sim_int(&opt, args),
                    "method {} args {:?}",
                    m.name,
                    args
                );
            }
            total_methods += 1;
        }
    }
    assert_eq!(total_methods, 800);
    assert!(ever_shrank_active);
}

fn random_program(rng: &mut Rng) -> Vec<u16> {
    enum Part {
        Raw(Vec<u16>),
        Br { u0: u16, target_slot: usize },
        Return(u8),
    }
    let slots = 32usize;
    let mut parts = Vec::new();
    let mut slot_start_part = Vec::new();
    for s in 0..slots {
        slot_start_part.push(parts.len());
        for _ in 0..(rng.range(3) + 1) {
            let dst = rng.range(8) as u16;
            let src = rng.range(8) as u16;
            match rng.range(20) {
                0 => parts.push(Part::Raw(vec![const4(dst, (rng.range(16) as i16) - 8)])),
                1 => parts.push(Part::Raw(const16(dst, (rng.range(257) as i16) - 128))),
                2 => parts.push(Part::Raw(vec![0x0001 | (dst << 8) | (src << 12)])),
                3 => parts.push(Part::Raw(vec![0x0001 | (dst << 8) | (dst << 12)])),
                4 => parts.push(Part::Raw(vec![0x00d8 | (dst << 8), src])),
                12 => parts.push(Part::Raw(vec![
                    0x0014 | (dst << 8),
                    rng.next() as u16,
                    rng.next() as u16,
                ])),
                13 => parts.push(Part::Raw(vec![0x0002 | (dst << 8), src])),
                14 => parts.push(Part::Raw(vec![0x007b | (dst << 8) | (src << 12)])),
                15 => parts.push(Part::Raw(vec![0x007c | (dst << 8) | (src << 12)])),
                16 => parts.push(Part::Raw(vec![
                    (0xb0 + rng.range(11) as u16) | (dst << 8) | (src << 12),
                ])),
                17 => parts.push(Part::Raw(vec![
                    (0x90 + rng.range(11) as u16) | (dst << 8),
                    ((rng.range(8) as u16) << 8) | src,
                ])),
                _ => {
                    if rng.range(2) == 0 {
                        parts.push(Part::Raw(vec![
                            (0xd0 + rng.range(8) as u16) | (dst << 8) | (src << 12),
                            (rng.range(21) as i16 - 10) as u16,
                        ]));
                    } else {
                        parts.push(Part::Raw(vec![
                            (0xd8 + rng.range(11) as u16) | (dst << 8),
                            ((rng.range(17) as u16) << 8) | src,
                        ]));
                    }
                }
            }
        }
        if s + 1 < slots && rng.range(3) != 0 {
            let t = s + 1 + rng.range(slots - s - 1);
            match rng.range(6) {
                0 => parts.push(Part::Br {
                    u0: 0x0029,
                    target_slot: t,
                }),
                5 => parts.push(Part::Br {
                    u0: 0x0032 | ((rng.range(8) as u16) << 8) | ((rng.range(8) as u16) << 12),
                    target_slot: t,
                }),
                _ => {
                    let op = (0x38 + rng.range(6)) as u8;
                    parts.push(Part::Br {
                        u0: u16::from(op) | ((rng.range(8) as u16) << 8),
                        target_slot: t,
                    });
                }
            }
        }
    }
    slot_start_part.push(parts.len());
    parts.push(Part::Return(rng.range(8) as u8));

    let mut pcs = Vec::with_capacity(parts.len() + 1);
    let mut pc = 0usize;
    for p in &parts {
        pcs.push(pc as u32);
        pc += match p {
            Part::Raw(v) => v.len(),
            Part::Br { .. } => 2,
            Part::Return(_) => 1,
        };
    }
    pcs.push(pc as u32);
    let mut out = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        match p {
            Part::Raw(v) => out.extend_from_slice(v),
            Part::Br {
                u0, target_slot, ..
            } => {
                out.push(*u0);
                out.push(
                    ((i64::from(pcs[slot_start_part[*target_slot]]) - i64::from(pcs[i])) as i16)
                        as u16,
                );
            }
            Part::Return(r) => out.push(0x000f | (u16::from(*r) << 8)),
        }
    }
    out
}

#[test]
fn packed_and_sparse_switch_payloads_relocate_soundly() {
    for sparse in [false, true] {
        let mut b = BufAsm::new();
        b.emit(&[const4(2, 9), 0x1101, 0x2201]);
        b.labels.insert("switch".into(), b.len());
        b.switch_op(if sparse { 0x2c } else { 0x2b }, 10, "payload");
        b.goto("default");
        if sparse {
            for i in 0..3 {
                b.label(&format!("c{i}"));
                b.emit(&[const4(0, (i + 5) as i16), 0x000f]);
            }
        } else {
            for i in 0..4 {
                b.label(&format!("c{i}"));
                b.emit(&[const4(0, (i + 1) as i16), 0x000f]);
            }
        }
        b.label("default");
        b.emit(&[const4(0, -7), 0x000f]);
        b.align_even();
        b.label("payload");
        if sparse {
            b.sparse_payload(&[-100, 50, 9000], &["c0", "c1", "c2"], "switch");
        } else {
            b.packed_payload(0, &["c0", "c1", "c2", "c3"], "switch");
        }
        let insns = b.finish();
        let mut m = TestMethod::static_int("sw", 12, insns);
        m.param_descs = vec!["I", "I"];
        let built = build_dex(&[m]);
        verify_dex(&built.bytes, &VerifyOptions::default()).unwrap();
        let (out, rep) = optimize_dex(&built.bytes, &OptimizeOptions::default()).unwrap();
        assert!(
            rep.methods_optimized >= 1,
            "switch method should optimize: {rep:#?}"
        );
        verify_dex(&out, &VerifyOptions::default()).unwrap();
        let off = code_off_of(&built.bytes, "sw");
        let orig = CodeItem::read(&built.bytes, off).unwrap();
        let opt = CodeItem::read(&out, off).unwrap();
        let mut probes = vec![-7, 0, 1, 2, 3, 4, 50, 51, -100, 8999, 9000, 9001];
        probes.extend(-300..300);
        for key in probes {
            assert_eq!(
                sim_int(&orig, [key, key]),
                sim_int(&opt, [key, key]),
                "sparse={sparse} key {key}"
            );
        }
    }
}

#[test]
fn try_catch_ranges_and_handlers_remap() {
    let mut v = Vec::new();
    v.push(0x1101); // 0 self move
    v.push(const4(2, 4)); // 1
    v.extend_from_slice(&[0x02d8, 0x0502]); // 2..3
    v.push(0x020f); // 4 return v2
    v.push(0x000d); // 5 move-exception v0
    v.push(0x000f); // 6 return v0
    let m = TestMethod {
        name: "trycatch".into(),
        return_desc: "I",
        param_descs: vec!["I", "I"],
        registers: 6,
        insns: v,
        tries: vec![TryItem {
            start_addr: 1,
            insn_count: 4,
            handler_off: 0,
        }],
        handlers: vec![CatchHandler {
            typed: vec![(0, 5)],
            catch_all: Some(5),
        }],
        with_debug: true,
    };
    let built = build_dex(&[m]);
    verify_dex(&built.bytes, &VerifyOptions::default()).unwrap();
    let (out, rep) = optimize_dex(&built.bytes, &OptimizeOptions::default()).unwrap();
    assert!(rep.methods_optimized >= 1);
    verify_dex(&out, &VerifyOptions::default()).unwrap();
    let off = code_off_of(&built.bytes, "trycatch");
    let orig = CodeItem::read(&built.bytes, off).unwrap();
    let opt = CodeItem::read(&out, off).unwrap();
    assert_eq!(sim_int(&orig, [2, 3]), sim_int(&opt, [2, 3]));
    for h in &opt.handlers {
        for &(_, addr) in &h.typed {
            assert_eq!(opt.insns[addr as usize] & 0xff, 0x0d);
        }
        if let Some(addr) = h.catch_all {
            assert_eq!(opt.insns[addr as usize] & 0xff, 0x0d);
        }
    }
}

#[test]
fn runtime_bug_gate_rejects_provable_crashes() {
    let make = |kind: usize| {
        let mut m = TestMethod::static_int("bug", 12, Vec::new());
        if kind == 0 {
            let c = const16(1, 123);
            m.insns = vec![const4(0, 0), c[0], c[1], 0x01b3, 0x010f];
        } else {
            m.insns = vec![0x00db, 0x0001, 0x000f];
        }
        build_dex(&[m])
    };
    for k in 0..2 {
        let b = make(k);
        assert!(verify_dex(
            &b.bytes,
            &VerifyOptions {
                strict: true,
                deny_runtime_bugs: false
            }
        )
        .is_ok());
        assert!(verify_dex(
            &b.bytes,
            &VerifyOptions {
                strict: true,
                deny_runtime_bugs: true
            }
        )
        .is_err());
        assert!(optimize_dex(
            &b.bytes,
            &OptimizeOptions {
                deny_runtime_bugs: true,
                ..Default::default()
            }
        )
        .is_err());
    }
}

#[test]
fn fuzz_mutated_dex_never_panics_and_outputs_reverify() {
    let seed = build_dex(&[TestMethod::static_int(
        "seed",
        12,
        random_program(&mut Rng(99)),
    )])
    .bytes;
    let mut rng = Rng(0xdeadbeef12345678);
    for i in 0..20_000 {
        let mut mutated = seed.clone();
        for _ in 0..(1 + rng.range(8)) {
            let pos = rng.range(mutated.len());
            mutated[pos] ^= (rng.next() & 0xff) as u8;
        }
        if i % 4 != 0 {
            checksums(&mut mutated);
        }
        let res = catch_unwind(AssertUnwindSafe(|| {
            let strict_ok = verify_dex(
                &mutated,
                &VerifyOptions {
                    strict: true,
                    deny_runtime_bugs: false,
                },
            )
            .is_ok();
            if strict_ok || i % 7 == 0 {
                if let Ok((out, _)) = optimize_dex(&mutated, &OptimizeOptions::default()) {
                    assert!(verify_dex(&out, &VerifyOptions::default()).is_ok());
                }
            }
        }));
        assert!(res.is_ok(), "panic on mutation iteration {i}");
    }
}

#[test]
fn parallel_dag_runner_caches_and_invalidates_outputs() {
    let dir = std::env::temp_dir().join(format!("sklapati-dag-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("in.txt");
    let out1 = dir.join("a.txt");
    let out2 = dir.join("b.txt");
    std::fs::write(&input, b"hello").unwrap();
    let tasks = vec![
        TaskSpec {
            name: "a".into(),
            program: "sh".into(),
            args: vec![
                "-c".into(),
                format!("cat {} > {}", input.display(), out1.display()),
            ],
            env: BTreeMap::new(),
            inputs: vec![input.clone()],
            outputs: vec![out1.clone()],
            depends_on: vec![],
        },
        TaskSpec {
            name: "b".into(),
            program: "sh".into(),
            args: vec![
                "-c".into(),
                format!(
                    "cat {} {} > {}",
                    out1.display(),
                    input.display(),
                    out2.display()
                ),
            ],
            env: BTreeMap::new(),
            inputs: vec![out1.clone(), input.clone()],
            outputs: vec![out2.clone()],
            depends_on: vec!["a".into()],
        },
    ];
    let r1 = run_task_graph(&tasks, &dir.join("cache"), 2).unwrap();
    assert_eq!(r1.executed_tasks, 2);
    let r2 = run_task_graph(&tasks, &dir.join("cache"), 2).unwrap();
    assert_eq!(r2.cached_tasks, 2);
    std::fs::write(&out1, b"tampered").unwrap();
    let r3 = run_task_graph(&tasks, &dir.join("cache"), 2).unwrap();
    assert_eq!(r3.executed_tasks, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_verifier_rejects_corruption_and_layout_drift() {
    let built = build_dex(&[TestMethod::static_int(
        "strict",
        12,
        vec![const4(0, 1), 0x000f, 0x0029, 0x0000],
    )]);
    verify_dex(&built.bytes, &VerifyOptions::default()).unwrap();
    let mut bad_sum = built.bytes.clone();
    bad_sum[20] ^= 1;
    assert!(verify_dex(&bad_sum, &VerifyOptions::default()).is_err());

    let mut drift = built.bytes.clone();
    let off = code_off_of(&drift, "strict");
    let isz = u32::from_le_bytes(drift[off + 12..off + 16].try_into().unwrap());
    drift[off + 12..off + 16].copy_from_slice(&(isz - 2).to_le_bytes());
    checksums(&mut drift);
    assert!(verify_dex(&drift, &VerifyOptions::default()).is_err());

    let m2 = TestMethod::static_int(
        "badbranch",
        12,
        vec![0x0029, 0x0003, const16(0, 7)[0], const16(0, 7)[1], 0x000f],
    );
    assert!(verify_dex(&build_dex(&[m2]).bytes, &VerifyOptions::default()).is_err());
}

#[test]
fn fill_array_data_payload_relocates_with_exact_byte_packing() {
    let mut insns = vec![0x0026, 0, 0, 0x1101, const4(2, 4), 0x02d8, 0x0302, 0x020f];
    let payload_pc = insns.len();
    insns.extend_from_slice(&[0x0300, 1, 13, 0]);
    let data_words = [0x0201, 0x0403, 0x0605, 0x0807, 0x0a09, 0x0c0b, 0x0d0c];
    insns.extend_from_slice(&data_words);
    insns[1] = payload_pc as u16;
    insns[2] = 0;

    let built = build_dex(&[TestMethod::static_int("arrdata", 12, insns)]);
    verify_dex(&built.bytes, &VerifyOptions::default()).unwrap();
    let (out, rep) = optimize_dex(&built.bytes, &OptimizeOptions::default()).unwrap();
    verify_dex(&out, &VerifyOptions::default()).unwrap();
    let opt = CodeItem::read(&out, code_off_of(&built.bytes, "arrdata")).unwrap();
    let payload_off = i64::from(i32::from_le_bytes([
        opt.insns[1] as u8,
        (opt.insns[1] >> 8) as u8,
        opt.insns[2] as u8,
        (opt.insns[2] >> 8) as u8,
    ]));
    assert!(payload_off >= 0);
    let pp = payload_off as usize;
    assert_eq!(opt.insns[pp..pp + 4], [0x0300, 1, 13, 0]);
    assert_eq!(&opt.insns[pp + 4..pp + 11], &data_words);
    assert!(rep.code_units_after <= rep.code_units_before);
}

#[test]
fn runtime_bug_gate_rejects_negative_arrays_and_oob_access() {
    for kind in [0usize, 1] {
        let make = |type_idx: u16| {
            let mut m = TestMethod::static_int("arrbug", 12, Vec::new());
            m.param_descs = vec!["I", "I", "[I"];
            if kind == 0 {
                m.insns = vec![const4(0, -3), 0x0123, type_idx, 0x1121, 0x010f];
            } else {
                m.insns = vec![
                    const4(0, 2),
                    0x0123,
                    type_idx,
                    const4(2, 5),
                    0x0344,
                    0x0201,
                    0x030f,
                ];
            }
            build_dex(&[m])
        };
        let initial = make(0);
        let dex = DexFile::parse(&initial.bytes).unwrap();
        let arr_type = (0..dex.type_ids.len())
            .find(|&i| dex.type_descriptor(i as u32).unwrap() == [u16::from(b'['), u16::from(b'I')])
            .unwrap() as u16;
        let built = make(arr_type);
        verify_dex(
            &built.bytes,
            &VerifyOptions {
                strict: true,
                deny_runtime_bugs: false,
            },
        )
        .unwrap();
        let err = verify_dex(
            &built.bytes,
            &VerifyOptions {
                strict: true,
                deny_runtime_bugs: true,
            },
        )
        .unwrap_err();
        let expected_code = if kind == 0 { "E2002" } else { "E2003" };
        assert!(
            matches!(err, crate::Error::Verify { code, .. } if code == expected_code),
            "got {err:?}"
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimResult {
    Value(i32),
    DivZero,
    Timeout,
    BadOp,
}

fn sim_int(c: &CodeItem, args: [i32; 2]) -> SimResult {
    let mut r = vec![0i32; usize::from(c.registers_size) + 4];
    let base = usize::from(c.registers_size) - usize::from(c.ins_size);
    r[base] = args[0];
    r[base + 1] = args[1];
    let u = &c.insns;
    let mut pc: i64 = 0;
    let read_i32 = |p: usize| {
        i32::from_le_bytes([
            u[p] as u8,
            (u[p] >> 8) as u8,
            u[p + 1] as u8,
            (u[p + 1] >> 8) as u8,
        ])
    };
    let s16 = |x: u16| i32::from(x as i16);
    for _ in 0..5000 {
        if pc < 0 || pc as usize >= u.len() {
            return SimResult::BadOp;
        }
        let p = pc as usize;
        let op = (u[p] & 0xff) as u8;
        let a = usize::from((u[p] >> 8) & 0xf);
        let b4 = usize::from((u[p] >> 12) & 0xf);
        let aa = usize::from((u[p] >> 8) & 0xff);
        match op {
            0x00 if u[p] >> 8 == 0 => pc += 1,
            0x01 => {
                r[a] = r[b4];
                pc += 1;
            }
            0x02 => {
                r[aa] = r[usize::from(u[p + 1])];
                pc += 2;
            }
            0x12 => {
                let raw = (u[p] >> 12) & 0xf;
                r[a] = if raw & 8 != 0 {
                    i32::from(raw) - 16
                } else {
                    i32::from(raw)
                };
                pc += 1;
            }
            0x13 => {
                r[aa] = s16(u[p + 1]);
                pc += 2;
            }
            0x14 => {
                r[aa] = read_i32(p + 1);
                pc += 3;
            }
            0x15 => {
                r[aa] = i32::from(u[p + 1]) << 16;
                pc += 2;
            }
            0x28 => {
                pc += i64::from(i32::from((u[p] >> 8) as u8 as i8));
            }
            0x29 => {
                pc += i64::from(s16(u[p + 1]));
            }
            0x2a => {
                pc += i64::from(read_i32(p + 1));
            }
            0x2b | 0x2c => {
                let key = r[aa];
                let pp = (pc + i64::from(read_i32(p + 1))) as usize;
                if op == 0x2b {
                    let size = usize::from(u[pp + 1]);
                    let idx = i64::from(key) - i64::from(read_i32(pp + 2));
                    if idx >= 0 && idx < size as i64 {
                        pc += i64::from(read_i32(pp + 4 + idx as usize * 2));
                    } else {
                        pc += 3;
                    }
                } else {
                    let size = usize::from(u[pp + 1]);
                    let mut chosen = None;
                    for i in 0..size {
                        if read_i32(pp + 2 + i * 2) == key {
                            chosen = Some(read_i32(pp + 2 + 2 * size + i * 2));
                            break;
                        }
                    }
                    pc += i64::from(chosen.unwrap_or(3));
                }
            }
            0x32..=0x37 => {
                let x = r[a];
                let y = r[b4];
                let cond = match op {
                    0x32 => x == y,
                    0x33 => x != y,
                    0x34 => x < y,
                    0x35 => x >= y,
                    0x36 => x > y,
                    _ => x <= y,
                };
                pc += if cond { i64::from(s16(u[p + 1])) } else { 2 };
            }
            0x38..=0x3d => {
                let x = r[aa];
                let cond = match op {
                    0x38 => x == 0,
                    0x39 => x != 0,
                    0x3a => x < 0,
                    0x3b => x >= 0,
                    0x3c => x > 0,
                    _ => x <= 0,
                };
                pc += if cond { i64::from(s16(u[p + 1])) } else { 2 };
            }
            0x7b => {
                r[a] = r[b4].wrapping_neg();
                pc += 1;
            }
            0x7c => {
                r[a] = !r[b4];
                pc += 1;
            }
            0x90..=0x9a => {
                let x = r[usize::from(u[p + 1] & 0xff)];
                let y = r[usize::from(u[p + 1] >> 8)];
                let res = match op {
                    0x90 => x.wrapping_add(y),
                    0x91 => x.wrapping_sub(y),
                    0x92 => x.wrapping_mul(y),
                    0x93 => {
                        if y == 0 {
                            return SimResult::DivZero;
                        }
                        x.wrapping_div(y)
                    }
                    0x94 => {
                        if y == 0 {
                            return SimResult::DivZero;
                        }
                        x.wrapping_rem(y)
                    }
                    0x95 => x & y,
                    0x96 => x | y,
                    0x97 => x ^ y,
                    0x98 => x.wrapping_shl((y as u32) & 31),
                    0x99 => x.wrapping_shr((y as u32) & 31),
                    _ => ((x as u32) >> ((y as u32) & 31)) as i32,
                };
                r[aa] = res;
                pc += 2;
            }
            0xb0..=0xba => {
                let x = r[a];
                let y = r[b4];
                let res = match op {
                    0xb0 => x.wrapping_add(y),
                    0xb1 => x.wrapping_sub(y),
                    0xb2 => x.wrapping_mul(y),
                    0xb3 => {
                        if y == 0 {
                            return SimResult::DivZero;
                        }
                        x.wrapping_div(y)
                    }
                    0xb4 => {
                        if y == 0 {
                            return SimResult::DivZero;
                        }
                        x.wrapping_rem(y)
                    }
                    0xb5 => x & y,
                    0xb6 => x | y,
                    0xb7 => x ^ y,
                    0xb8 => x.wrapping_shl((y as u32) & 31),
                    0xb9 => x.wrapping_shr((y as u32) & 31),
                    _ => ((x as u32) >> ((y as u32) & 31)) as i32,
                };
                r[a] = res;
                pc += 1;
            }
            0xd0..=0xe2 => {
                let (dst, src, lit) = if (0xd0..=0xd7).contains(&op) {
                    (a, b4, s16(u[p + 1]))
                } else {
                    (
                        aa,
                        usize::from(u[p + 1] & 0xff),
                        i32::from((u[p + 1] >> 8) as u8 as i8),
                    )
                };
                let x = r[src];
                let rel = if (0xd0..=0xd7).contains(&op) {
                    op - 0xd0
                } else {
                    op - 0xd8
                };
                let res = match rel {
                    0 => x.wrapping_add(lit),
                    1 => lit.wrapping_sub(x),
                    2 => x.wrapping_mul(lit),
                    3 => {
                        if lit == 0 {
                            return SimResult::DivZero;
                        }
                        x.wrapping_div(lit)
                    }
                    4 => {
                        if lit == 0 {
                            return SimResult::DivZero;
                        }
                        x.wrapping_rem(lit)
                    }
                    5 => x & lit,
                    6 => x | lit,
                    7 => x ^ lit,
                    8 => x.wrapping_shl((lit as u32) & 31),
                    9 => x.wrapping_shr((lit as u32) & 31),
                    _ => ((x as u32) >> ((lit as u32) & 31)) as i32,
                };
                r[dst] = res;
                pc += 2;
            }
            0x0f => return SimResult::Value(r[aa]),
            _ => return SimResult::BadOp,
        }
    }
    SimResult::Timeout
}

struct BufAsm {
    words: Vec<u16>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String, u8)>,
}
impl BufAsm {
    fn new() -> Self {
        Self {
            words: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }
    fn len(&self) -> usize {
        self.words.len()
    }
    fn label(&mut self, s: &str) {
        self.labels.insert(s.to_string(), self.words.len());
    }
    fn emit(&mut self, u: &[u16]) {
        self.words.extend_from_slice(u);
    }
    fn align_even(&mut self) {
        if self.words.len() % 2 != 0 {
            self.words.push(0);
        }
    }
    fn goto(&mut self, label: &str) {
        self.fixups
            .push((self.words.len(), label.to_string(), 0x29));
        self.emit(&[0x0029, 0]);
    }
    fn switch_op(&mut self, op: u16, reg: u16, payload_label: &str) {
        self.fixups
            .push((self.words.len(), payload_label.to_string(), 0x31));
        self.emit(&[op | (reg << 8), 0, 0]);
    }
    fn packed_payload(&mut self, first_key: i32, targets: &[&str], switch_label: &str) {
        self.align_even();
        self.emit(&[
            0x0100,
            targets.len() as u16,
            first_key as u16,
            (first_key as u32 >> 16) as u16,
        ]);
        for &t in targets {
            let pos = self.words.len();
            self.emit(&[0, 0]);
            self.fixups.push((pos, format!("{t}|{switch_label}"), 0x52));
        }
    }
    fn sparse_payload(&mut self, keys: &[i32], targets: &[&str], switch_label: &str) {
        self.align_even();
        self.emit(&[0x0200, keys.len() as u16]);
        for &k in keys {
            self.emit(&[k as u16, (k as u32 >> 16) as u16]);
        }
        for &t in targets {
            let pos = self.words.len();
            self.emit(&[0, 0]);
            self.fixups.push((pos, format!("{t}|{switch_label}"), 0x52));
        }
    }
    fn finish(mut self) -> Vec<u16> {
        for (pos, label, kind) in self.fixups.clone() {
            let (target_name, switch_name) = if label.contains('|') {
                let mut it = label.split('|');
                (it.next().unwrap(), it.next().unwrap())
            } else {
                (label.as_str(), "")
            };
            let target = *self.labels.get(target_name).unwrap() as i64;
            let base = if kind == 0x52 {
                *self.labels.get(switch_name).unwrap() as i64
            } else {
                pos as i64
            };
            let delta = target - base;
            match kind {
                0x29 => self.words[pos + 1] = delta as i16 as u16,
                0x31 => {
                    self.words[pos + 1] = delta as u16;
                    self.words[pos + 2] = ((delta as i32 as u32) >> 16) as u16;
                }
                0x52 => {
                    self.words[pos] = delta as u16;
                    self.words[pos + 1] = ((delta as i32 as u32) >> 16) as u16;
                }
                _ => unreachable!(),
            }
        }
        self.words
    }
}
