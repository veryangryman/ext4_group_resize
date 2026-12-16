// SPDX-License-Identifier: GPL-2.0-only
//! Snapshot and private file runners for tests/journal-replay.py.
use super::{
    plan::{Change, Plan},
    *,
};
use live::{Locations, select, start_recipe};
use std::{
    fs::File,
    io::{Read, Write},
};

fn verification() -> Result<Verify> {
    let verify = match std::env::var("E4GR_TEST_VERIFY") {
        Ok(spec) => {
            let (mode, arg) = spec
                .split_once(':')
                .ok_or("missing verification argument")?;
            Verify::new(
                mode.parse().map_err(|_| "invalid mode")?,
                arg.parse().map_err(|_| "invalid argument")?,
            )?
        }
        Err(std::env::VarError::NotPresent) => Verify::default(),
        Err(_) => return Err("invalid verification request".into()),
    };
    Ok(verify)
}

fn in_place(file: block_io::FileBlocks, access: binding::Access, action: &str) -> Result<()> {
    let pause = std::env::var("E4GR_TEST_PAUSE")
        .ok()
        .map(|s| s.parse().map_err(|_| "invalid pause"))
        .transpose()?;
    let options = live::StartOptions {
        verify: verification()?,
        excluded: Vec::new(),
        map_memory_mib: 1,
    };
    live::execute(file, access, action, options, pause)
}

fn image(mut f: &File) -> Vec<Block> {
    let bytes = usize::try_from(f.metadata().unwrap().len()).unwrap();
    assert!(bytes.is_multiple_of(BS));
    grid(bytes / BS).unwrap();
    let mut disk = vec![[0; BS]; bytes / BS];
    f.read_exact(disk.as_flattened_mut()).unwrap();
    assert_eq!(f.read(&mut [0]).unwrap(), 0);
    disk
}
fn snapshot(disk: &[Block]) {
    File::create_new("out.img")
        .unwrap()
        .write_all(disk.as_flattened())
        .unwrap();
}

fn recipe(
    ipg: [u32; 2],
    probe_capacity: Option<usize>,
    input: &mut impl FnMut() -> usize,
) -> Result<Recipe> {
    let r = Recipe::new(ipg, std::array::from_fn(|_| input()))?;
    let memory = input();
    let pages = probe_capacity.unwrap_or_else(&mut *input);
    r.configure([memory, pages, input(), input()], || input()..input())
}

fn snapshot_source(blocks: usize) -> Result<File> {
    let file = File::open("in.img").map_err(|e| e.to_string())?;
    crate::image::discover(&file, Grid::V5.positions(blocks as u64))?;
    Ok(file)
}

fn fixed_recipe(h: &Header, map: &Map, rows: &[[usize; 4]], recipe: Recipe) -> Result<Recipe> {
    let recipe = recipe.fixed()?;
    let file = snapshot_source(h.blocks)?;
    let selected = select(&file, h.blocks, h.ipg[1], &recipe, usize::MAX)?;
    let layout = selected.layout;
    require(
        selected.control == h.control as u64
            && selected.slots == h.slots.map(|p| p as u64)
            && layout.fixed.clone().map(|r| r.start)
                == [h.maps[0] as u64, h.maps[1] as u64, h.spare as u64]
            && layout.fixed[2].end - layout.fixed[2].start == u64::from(h.capacity)
            && layout.rows.len() == h.rows
            && layout
                .rows
                .iter()
                .zip(rows)
                .all(|(r, &[id, offset, start, len])| {
                    id == r.stream
                        && offset as u64 == r.offset
                        && start as u64 == r.area.start
                        && len as u64 == r.area.end - r.area.start
                }),
        "bootstrap reservation mismatch",
    )?;
    planning::estimate(
        h.ipg,
        recipe,
        planning::Placement::Fixed(&map.reserved, h.control),
        h.blocks,
    )
}

fn prepare(
    disk: &mut [Block],
    target: Option<&[Block]>,
    identity: binding::Target,
    command: &str,
    io: &mut Io,
    mut input: impl FnMut() -> usize,
) -> Result<()> {
    let slots = grid(disk.len())?;
    let mut ipg = [word(&disk[0], 1064), 64];
    let (loc, initial) = if command == "start-bounded" {
        ipg[1] = input().try_into().map_err(|_| "invalid target density")?;
        let file = snapshot_source(disk.len())?;
        let recipe = Recipe::pending_inputs(ipg, [input(), input(), input()])?
            .configure([input(), 1, input(), input()], || input()..input())?;
        let (loc, recipe, selected) = Locations::bootstrap(&file, disk.len(), ipg, recipe)?;
        require(selected == slots, "bootstrap grid mismatch")?;
        (loc, Some(recipe))
    } else {
        (Locations::read(disk.len(), &mut input)?, None)
    };
    let mut h = loc.header(disk, identity, ipg, slots, verification()?)?;
    let page = |i| loc.page(i);
    let map = Map::decode(&h, page)?;
    require(
        h.slots
            .iter()
            .all(|&a| disk[a..a + 2].iter().all(|b| !b.starts_with(b"E4GRJNL"))),
        "existing journal",
    )?;
    let initialize = |disk: &mut [Block], h: &Header, io: &mut Io| -> Result<()> {
        for x in h.maps {
            for i in 0..h.map_len() {
                io.store(disk, x + i, &page(i))?;
            }
            let area = &disk[x..x + h.map_len()];
            require(
                sha256(area.as_flattened()) == h.map_hash,
                "initial map verification",
            )?;
        }
        h.publish(disk, io)
    };
    let Some(target) = target else {
        if initial.is_none() {
            h.ipg[1] = u32::try_from(input()).map_err(|_| "invalid target density")?;
        }
        h.recipe = Some(if let Some(r) = initial {
            r
        } else if command == "start-fixed" {
            let probe = recipe(h.ipg, Some(disk.len() - planning::STAGES), &mut input)?;
            fixed_recipe(&h, &map, &loc.rows, probe)?
        } else {
            let recipe = recipe(h.ipg, None, &mut input)?;
            let (levels, pages) = (input(), input());
            if command == "start-auto" {
                let measured = planning::estimate(
                    h.ipg,
                    recipe.clone(),
                    planning::Placement::Search(map.streams[2].len()),
                    disk.len(),
                )?;
                require(
                    (recipe.pages, levels, pages)
                        == (measured.pages, measured.levels, measured.saved_pages),
                    "changed sort estimate",
                )?;
            }
            if (levels, pages) == (0, 0) {
                recipe
            } else {
                recipe.checkpoints(levels, pages)?
            }
        });
        map.check_exclusions(&h)?;
        planning::layout(&h, &map)?;
        h.params = h.parameters(plan::source_root(disk, &h, &map)?);
        Header::decode(&h.encode(), h.blocks, slots, 1)?;
        return initialize(disk, &h, io);
    };
    require(
        word(&target[0], 1064) == 64 && map.streams[2].is_empty(),
        "unexpected profile",
    )?;
    let n = input();
    require(n > 0 && n <= disk.len(), "invalid write count")?;
    let mut changes = Vec::new();
    for j in 0..n {
        let addr = input();
        require(addr < disk.len(), "invalid source address")?;
        let old = (input() == 1).then(|| Box::new(disk[addr]));
        changes.push(Change {
            addr,
            batch: if addr == 0 { j.div_ceil(8) } else { j / 8 },
            old,
            new: Box::new(target[addr]),
        });
    }
    let pairs = (0..input())
        .map(|_| (input() as u32, input() as u32))
        .collect();
    let plan = Plan { changes, pairs };
    let roots = plan.roots(disk, &h, &map)?;
    initialize(disk, &h, io)?;
    h = h.next(PREPARED, 0);
    h.manifests = roots;
    let (index, data) = plan.encode(&h);
    h.root = sha256(&index);
    h.root_len = index.len() / BS;
    for stream in &map.streams[..2] {
        require(
            stream.len() * BS == index.len() + data.len(),
            "capacity mismatch",
        )?;
        for (addr, block) in stream
            .iter()
            .zip(index.chunks_exact(BS).chain(data.chunks_exact(BS)))
        {
            disk[addr].copy_from_slice(block);
        }
    }
    let mut io = Io::default();
    let verified = Map::read(disk, &h, &mut io)?;
    reader::Reader::open(disk, &h, &verified, &mut io)?;
    require(io.warnings == 0, "degraded at PREPARED")?;
    h.publish(disk, &mut io)
}

#[test]
#[ignore = "in-place restart on a private tmpfs file only"]
fn file_experiment() -> Result<()> {
    require(
        std::env::var("E4GR_TEST_SAMPLE").as_deref() == Ok("1"),
        "test only",
    )?;
    let action = std::env::var("E4GR_TEST_FILE_ACTION").map_err(|_| "missing action")?;
    if matches!(
        action.as_str(),
        "status"
            | "check-map"
            | "check-index"
            | "check-plan"
            | "check-state"
            | "check-overlay"
            | "check-views"
            | "check-objects"
            | "check-actual"
            | "check-planning"
    ) {
        let file = block_io::FileBlocks::open(true)?;
        return file.status(&binding::Access::read()?, &action);
    }
    in_place(
        block_io::FileBlocks::open(false)?,
        binding::Access::read()?,
        &action,
    )
}

#[cfg(e4gr_qemu)]
#[test]
#[ignore = "only in the disposable virtio guest"]
fn device_experiment() -> Result<()> {
    let action = std::env::var("E4GR_TEST_FILE_ACTION").map_err(|_| "missing action")?;
    let (file, access) = block_io::FileBlocks::guest_device(&action)?;
    if action == "status" {
        return file.status(&access, &action);
    }
    in_place(file, access, &action)
}

#[test]
fn direct_exclusions_follow_filesystem_size() -> Result<()> {
    let end = MAX_BLOCKS + 123;
    let ranges = || vec![end - 1..end, end - 2..end - 1];
    let (_, r) = start_recipe(512, "64", end, ranges(), 1)?;
    assert_eq!(r.excluded.len(), 1);
    assert_eq!(r.excluded[0], end - 2..end);
    assert!(start_recipe(512, "64", end - 1, ranges(), 1).is_err());
    Ok(())
}

#[test]
fn direct_start_resolves_policy_before_reserving_space() -> Result<()> {
    for (source, request, target, policy, strategy) in [
        (512, "64", 64, "hybrid", "anchor"),
        (64, "512 hybrid", 512, "hybrid", "anchor"),
        (512, "64 full", 64, "full", "anchor"),
        (64, "512 full", 512, "full", "anchor"),
        (64, "full", 64, "full", "identity"),
        (512, "512 full", 512, "full", "identity"),
    ] {
        let (ipg, r) = start_recipe(source, request, 7936, Vec::new(), 1)?;
        assert_eq!(ipg, [source, target]);
        assert_eq!((r.policy(), r.strategy()), (policy, strategy));
    }
    for request in [
        "",
        "512",
        "512 hybrid",
        "hybrid",
        "65 full",
        "0 full",
        "64 unknown",
        "full 64",
        "64 hybrid full",
        "full full",
    ] {
        assert!(
            start_recipe(512, request, 7936, Vec::new(), 1).is_err(),
            "{request}"
        );
    }
    Ok(())
}

#[test]
#[ignore = "run by tests/journal-replay.py in tmpfs"]
fn experiment() {
    assert!(std::env::var_os("E4GR_TEST_SAMPLE").is_some());
    let args = std::io::read_to_string(std::io::stdin()).unwrap();
    let mut words = args.split_whitespace();
    let command = words.next().unwrap();
    let fields: Vec<_> = words.collect();
    let file = File::open("in.img").unwrap();
    let input = planning::Input::new(&file, file.metadata().unwrap().len()).unwrap();
    let mut disk = image(&file);
    let mut io = Io::injected();
    let result = binding::Access::read().and_then(|access| {
        match command {
            "status" => return access.status(&disk),
            "rebind" | "adopt-copy" => {
                return access.change(&mut disk, &mut io, command == "adopt-copy", &fields);
            }
            "estimate" => {
                access.initial(disk.len())?;
                let mut numbers = fields.iter().map(|n| n.parse::<usize>().unwrap());
                let ipg =
                    u32::try_from(numbers.next().unwrap()).map_err(|_| "invalid target density")?;
                let ipg = [word(&disk[0], 1064), ipg];
                let r = recipe(ipg, Some(disk.len() - planning::STAGES), &mut || {
                    numbers.next().unwrap()
                })?;
                require(numbers.next().is_none(), "unexpected estimation fields")?;
                let r = crate::journal::budget::settle(|size, pass| {
                    let measured = planning::estimate(
                        ipg, r.clone(), planning::Placement::Search(usize::try_from(size).map_err(|_| "invalid scratch size")?), disk.len()
                    )?;
                    println!("estimate_pass={pass} requested_blocks={size} scratch_blocks={} merge_points={} sort_pages={} saved_pages={}",
                        measured.scratch(), measured.levels, measured.pages, measured.saved_pages);
                    Ok((measured.scratch() as u64, measured))
                })?;
                println!(
                    "estimate sort_pages={} merge_points={} saved_pages={} scratch_blocks={}",
                    r.pages,
                    r.levels,
                    r.saved_pages,
                    r.scratch()
                );
                return Ok(());
            }
            "prepare" | "start" | "start-auto" | "start-fixed" | "start-bounded" => {
                let identity = access.initial(disk.len())?;
                let target = (command == "prepare").then(|| image(&File::open("target.img").unwrap()));
                let mut numbers = fields.iter().map(|n| n.parse().unwrap());
                prepare(
                    &mut disk,
                    target.as_deref(),
                    identity,
                    command,
                    &mut io,
                    || numbers.next().unwrap(),
                )?;
                assert!(numbers.next().is_none());
                return Ok(());
            }
            _ => access.ordinary(&disk)?,
        }
        let limit = match fields.as_slice() {
            [] => None,
            [v] => Some(v.parse::<usize>().unwrap()),
            _ => return Err("unexpected arguments".into()),
        };
        match command {
            "plan" | "cancel" => {
                planning::advance(&mut disk, input, command == "cancel", limit.unwrap(), &mut io)
            }
            "resume" | "rollback" => executor::replay(&mut disk, command == "rollback", limit, &mut io),
            "finish" | "verify" => {
                let limit = limit.unwrap();
                scan(&disk).and_then(|h| {
                    completion::finish(&mut disk, h, limit, command == "verify", &mut io)
                })
            }
            _ => panic!("unknown test action"),
        }
    });
    match result {
        Ok(()) if matches!(command, "status" | "estimate") => (),
        Ok(()) => snapshot(&disk),
        Err(e) => println!("refused: {e}"),
    }
}
