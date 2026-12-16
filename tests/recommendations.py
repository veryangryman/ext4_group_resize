# SPDX-License-Identifier: GPL-2.0-only
"""Independent checks using only pre-existing, per-plan report fields."""
from collections import defaultdict
from decimal import Decimal
from itertools import zip_longest


def compare_previous(current, previous, *, include_index_stats=False):
    # Releases before 0.31 have no recommendation lines. Only the older
    # live-inode comparisons also normalize temporary index statistics.
    with previous.open('rb') as old, current.open('rb') as new:
        legacy = not any(line.startswith(b'recommendation=') for line in old)
        old.seek(0)

        def rows(stream):
            for line in stream:
                if legacy and line.startswith(b'recommendation='):
                    continue
                if include_index_stats:
                    yield line
                elif not line.startswith(b'external_index='):
                    yield line.split(b' map_bytes=')[0]
        for a, b in zip_longest(rows(new), rows(old)):
            assert a == b, (a, b)


def verify(text):
    plans = defaultdict(dict)
    answers = defaultdict(list)
    failed = {}
    densities = set()
    for line in text.splitlines():
        tag = line.partition(' ')[0]
        if tag.startswith('ipg='):
            densities.add(tag[4:])
        if tag not in ('recommendation=selected', 'recommendation=none', 'mapping=verified',
                       'write_set=verified', 'journal_space=found', 'journal_space=not_needed',
                       'locality'):
            continue
        if tag == 'locality' and 'sample=all' not in line:
            continue
        row = dict(item.split('=', 1) for item in line.split()[1:])
        p = row['ipg']
        if tag == 'recommendation=none':
            assert p not in failed
            failed[p] = row['reason']
        elif tag == 'recommendation=selected':
            answers[p].append(row)
        else:
            plans[p].setdefault((row['strategy'], row['policy']), {}).update(row)

    assert densities and densities == set(answers) | set(failed)
    assert not set(answers) & set(failed)
    for p in densities:
        eligible = {k: row for k, row in plans[p].items() if 'reserved_blocks' in row}
        if p in failed:
            reason = failed[p]
            if reason == 'target_counter':
                assert any(line.startswith(f'ipg={p} ') and 'target_counter_ok=false' in line
                           for line in text.splitlines())
            else:
                assert not eligible
            continue

        baseline = answers[p][0]
        assert 'writes' in baseline['goals'].split(',')
        goals = {'writes': 'write_blocks', 'journal': 'reserved_blocks',
                 'moves': 'total_moves', 'locality': 'mean_s'}
        if baseline['mean_s'] == 'n/a':
            del goals['locality']
        seen = set()
        for answer in answers[p]:
            key = answer['strategy'], answer['policy']
            assert key not in seen
            seen.add(key)
            row = eligible[key]
            assert int(answer['evaluated']) == len(plans[p])
            assert int(answer['eligible']) == len(eligible)
            for field in ('write_blocks', 'undo_blocks', 'reserved_blocks', 'total_moves',
                          'mean_c', 'mean_f', 'mean_s'):
                assert row[field] == answer[field], (field, row, answer)
            assert row.get('spare_blocks', '0') == answer['spare_blocks']
            for goal in answer['goals'].split(','):
                field = goals.pop(goal)
                assert Decimal(row[field]) == min(Decimal(v[field]) for v in eligible.values())
            for field, delta in [('write_blocks', 'delta_write_blocks'),
                                 ('reserved_blocks', 'delta_reserved_blocks'),
                                 ('total_moves', 'delta_moves')]:
                assert int(answer[delta]) == int(row[field]) - int(baseline[field])
            if row['mean_s'] == 'n/a':
                assert answer['delta_mean_s'] == 'n/a'
            else:
                d = Decimal(row['mean_s']) - Decimal(baseline['mean_s'])
                assert abs(d - Decimal(answer['delta_mean_s'])) <= Decimal('0.000002')
        assert not goals, goals
