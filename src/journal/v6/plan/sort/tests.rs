// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::journal::v6::fixed::{Run, tests::fixture};

const TARGET: Hash = [87; 32];
const N: u32 = 4 * 65536 + 13;

fn sorted(i: u32) -> Pair {
    (11 + i, 400000 + i)
}

fn start() -> Result<(Image, Header, Fixed)> {
    let (mut h, mut fixed) = fixture();
    fixed.params.bpg = 16;
    fixed.params.sort_mib = 1;
    fixed.params.scratch = 1026;
    fixed.params.saved = 2;
    h.streams[0].cap = 1030;
    h.streams[1].cap = 521;
    fixed.runs[0] = Run {
        stream: 0,
        logical: 0,
        physical: 5000,
        len: 300,
    };
    fixed.runs.insert(
        1,
        Run {
            stream: 0,
            logical: 300,
            physical: 7000,
            len: 730,
        },
    );
    for r in &mut fixed.runs {
        if matches!(r.stream, 1 | 5) {
            r.physical = if r.stream == 1 { 8000 } else { 9000 };
            r.len = 521;
        }
    }
    let (image, init) = fixed.begin(h)?;
    let h = image.start_planning(&init)?;
    Ok((image, h, fixed))
}
fn changes() -> impl Iterator<Item = Result<Change>> {
    std::iter::once(Ok(Change {
        block: 0,
        protected: true,
        page: Box::new([85; 4096]),
    }))
}

fn cut(image: &Image, h: &Header, pairs: Input<'_>, at: Event, first: usize) -> Result<Header> {
    let mut seen = Vec::new();
    let result = prepare_sorted(image, h, TARGET, pairs, changes(), |step, _| {
        if let Event::Data(i) = step {
            seen.push(i);
        }
        require(step != at, "cut")
    });
    assert_eq!(result.unwrap_err(), "cut");
    let end = match at {
        Event::Data(n) | Event::Checked(n) | Event::Sealed(n) => n,
        _ => 8,
    };
    assert!(seen.into_iter().eq(first..=end));
    Ok(image.select()?.header)
}

#[test]
fn merge_reopens_only_the_live_runs_and_hands_off_to_both_copies() -> Result<()> {
    let pairs = Input {
        len: N as usize,
        get: &|i| Ok(sorted(2 * i as u32 % N)),
    };
    let (image, mut h, fixed) = start()?;
    let schedule = Schedule::new(&fixed, pairs, TARGET)?;
    assert_eq!(schedule.tasks.len(), 8);
    let store = Store {
        image: &image,
        fixed: &fixed,
    };
    // Five initial runs, two groups of up to four inputs, one final merge.
    for n in 1..=8 {
        let old = h.clone();
        h = cut(&image, &h, pairs, Event::Data(n), n)?;
        assert_eq!(h, old);
        // A torn last page belongs to an unpublished output.
        let task = &schedule.tasks[n - 1];
        let last = task.offset + (task.rows.len().div_ceil(ROWS) - 1) as u64;
        let block = store.x_block(&h, last)?;
        image.file.write_all_at(&[9; 77], block * BLOCK).unwrap();
        h = cut(&image, &h, pairs, Event::Checked(n), n)?;
        assert_eq!(h, old);
        h = cut(&image, &h, pairs, Event::Sealed(n), n)?;
        assert_eq!(h.seq, old.seq + 1);
        if n == 6 {
            // The remaining run of level zero and the first merged output
            // are live. The first consumed run is no longer a dependency.
            let block = store.x_block(&h, 2)?;
            image.file.write_all_at(&[3; 4096], block * BLOCK).unwrap();
            // Lose one latest control record. The next run must repair it.
            image.store((h.seq % 2) as usize, &[0; 4096])?;
            assert!(image.select()?.missing.is_some());
        }
    }
    assert_eq!(schedule.slot(8), 0);
    h = cut(&image, &h, pairs, Event::Build(Step::Checked), 9)?;
    assert_eq!(h.built, 0);
    h = cut(&image, &h, pairs, Event::Build(Step::Sealed), 9)?;
    assert_eq!(h.built, 1);
    let ready = prepare_sorted(&image, &h, TARGET, pairs, changes(), |step, _| {
        assert!(matches!(step, Event::Build(_)));
        Ok(())
    })?;
    let (control, initial, _) = start()?;
    let reference = prepare(
        &control,
        &initial,
        TARGET,
        (0..N).map(|i| Ok(sorted(i))),
        changes(),
        |_, _| Ok(()),
    )?;
    assert_eq!(ready.plan, reference.plan);
    let prepared = reader::Prepared::open(&image.file, Audit::Synthetic)?;
    assert!(prepared.pairs().eq((0..N).map(sorted)));
    for r in fixed.runs.iter().filter(|r| r.stream != 0) {
        let mut a = [0; 4096];
        let mut b = [0; 4096];
        for block in r.physical..r.physical + r.len {
            control.file.read_exact_at(&mut a, block * BLOCK).unwrap();
            image.file.read_exact_at(&mut b, block * BLOCK).unwrap();
            assert!(a == b, "different plan at block {block}");
        }
    }
    Ok(())
}

#[test]
fn refuses_stale_input_invalid_pairs_and_insufficient_reservations() -> Result<()> {
    let (image, h, mut fixed) = start()?;
    let pairs = [sorted(2), sorted(1), sorted(0)];
    let attempt = |h: &Header, p: &[Pair]| {
        prepare_sorted(
            &image,
            h,
            TARGET,
            Input {
                len: p.len(),
                get: &|i| Ok(p[i]),
            },
            changes(),
            |_, _| Ok(()),
        )
        .unwrap_err()
    };
    assert_eq!(
        attempt(&h, &[pairs[0], pairs[0]]),
        "unordered or invalid sorted pair"
    );
    assert_eq!(image.select()?.header, h);
    let h = cut(
        &image,
        &h,
        Input {
            len: 3,
            get: &|i| Ok(pairs[i]),
        },
        Event::Sealed(1),
        1,
    )?;
    assert_eq!(
        attempt(&h, &[pairs[1], pairs[0], pairs[2]]),
        "wrong sort input or cursor"
    );
    assert_eq!(image.select()?.header, h);
    fixed.params.run_limit = 1;
    let many = Input {
        len: 65537,
        get: &|_| panic!("read before bounds check"),
    };
    assert_eq!(
        Schedule::new(&fixed, many, TARGET).err().unwrap(),
        "sort run limit"
    );
    fixed.params.run_limit = 2;
    for (t, z) in [(257, 2), (258, 1)] {
        fixed.params.scratch = t;
        fixed.params.saved = z;
        assert_eq!(
            Schedule::new(&fixed, many, TARGET).err().unwrap(),
            "insufficient T or Z"
        );
    }
    Ok(())
}

#[test]
fn refuses_changed_generator_and_damage_between_check_and_use() -> Result<()> {
    let (image, h, fixed) = start()?;
    let pass = std::cell::Cell::new(0);
    let changing = Input {
        len: 3,
        get: &|i| {
            if i == 0 {
                pass.set(pass.get() + 1);
            }
            Ok(sorted(i as u32 + pass.get()))
        },
    };
    assert_eq!(
        prepare_sorted(&image, &h, TARGET, changing, changes(), |_, _| Ok(())).unwrap_err(),
        "sort input changed before generation"
    );
    assert_eq!(image.select()?.header, h);
    let pairs = Input {
        len: 65537,
        get: &|i| Ok(sorted(i as u32)),
    };
    let store = Store {
        image: &image,
        fixed: &fixed,
    };
    let first = store.x_block(&h, 2)?;
    let damage = || image.file.write_all_at(&[42; 8], first * BLOCK).unwrap();
    let error = prepare_sorted(&image, &h, TARGET, pairs, changes(), |event, _| {
        if event == Event::Data(1) {
            damage();
        }
        Ok(())
    })
    .unwrap_err();
    assert_eq!(error, "bad sorted run readback");
    assert_eq!(image.select()?.header, h);
    let error = prepare_sorted(&image, &h, TARGET, pairs, changes(), |event, _| {
        if event == Event::Sealed(2) {
            // Alter padding in the second input to preserve key order.
            let x = store.x_block(&h, 2 + 128)?;
            image.file.write_all_at(&[77], x * BLOCK + 333).unwrap();
        }
        Ok(())
    })
    .unwrap_err();
    assert_eq!(error, "sort input changed during read");
    let pending = image.select()?.header;
    assert_eq!(pending.seq, h.seq + 2);
    assert_eq!(pending.built, 0);
    // A synthetic source cannot authorize a fresh generation. The previous
    // checkpoint is intact and must not be selected as a fallback either.
    assert_eq!(
        prepare_sorted(&image, &pending, TARGET, pairs, changes(), |_, _| Ok(())).unwrap_err(),
        "changed sort source"
    );
    assert_eq!(image.select()?.header, pending);
    Ok(())
}
