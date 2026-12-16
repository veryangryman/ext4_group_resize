#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
# Abstract user commands at durable boundaries, no ext4 data or actual writes.
python3 -I - <<'PY'
from itertools import product

# Each edge is one acknowledged state publication. P and V are the two
# possible holds. A0 and R0 are durable direction decisions before any I/O
# to target blocks. The two cleanup outcomes have no route back into W.
edges = {
    "L": ("P", "J"), "P": ("A0", "J"),
    "A0": ("A1", "forward"), "A1": ("A2", "forward"),
    "A2": ("V", "J"), "V": ("C", "J"),
    "R0": ("R1", "back"), "R1": ("R2", "back"), "R2": ("B", "J"),
    "C": ("done", "cleanup"), "B": ("restored", "cleanup"),
    "X": ("cancelled", "cleanup"),
}
reverse = {"P", "A0", "A1", "A2", "V"}
commands = ("status", "resume", "apply", "commit", "cancel", "rollback")

def trace(state, cmd, prepare, pause, *, valid=True, verified=True, empty=False):
    if cmd == "status":
        return []
    if not valid or state not in edges:
        return None
    if cmd == "rollback" and state in reverse:
        return [("R0", "J")] + trace("R0","resume",prepare,pause)
    if cmd == "cancel" and state == "L":
        return [("X", "J")] + trace("X","resume",prepare,pause)
    if not (cmd == "resume" or (cmd == "apply" and state == "P")
            or (cmd == "commit" and state == "V")
            or (cmd == "rollback" and state in ("R0","R1","R2"))):
        return None
    result = []
    while state in edges:
        if state == "L" and empty:
            return trace(state, "cancel", prepare, pause)
        if state == "P" and prepare and cmd != "apply":
            break
        if state == "V" and pause and cmd != "commit":
            break
        if state in ("A2","V") and not verified:
            break
        state, io = edges[state]
        result.append((state,io))
        cmd = "resume"
    return result

# Expected command boundaries are independent of the transition table.
expected = {
    (False,False): [("resume","done")],
    (False,True):  [("resume","V"),("commit","done")],
    (True,False):  [("resume","P"),("apply","done")],
    (True,True):   [("resume","P"),("apply","V"),("commit","done")],
}
# Check every persisted restart position, including the instant between
# explicit apply and the first target write.
checks = 0
for flags, steps in expected.items():
    prepare,pause = flags
    # full at the old density, after J has already been published.
    assert trace("L", "resume", *flags, empty=True) == [("X","J"), ("cancelled","cleanup")]
    assert trace("X", "resume", *flags) == [("cancelled","cleanup")]
    assert trace("L", "status", *flags, empty=True) == []
    assert trace("L", "resume", *flags, empty=True, valid=False) is None
    state = "L"
    path = []
    for cmd,end in steps:
        log = trace(state,cmd,*flags)
        assert log and log[-1][0] == end
        state=end
        path.extend(log)
    assert [s for s,_ in path] == ["P","A0","A1","A2","V","C","done"]
    assert [s for s,io in path if io=="forward"] == ["A1","A2"]
    for state,cmd in product(edges,commands):
        result = trace(state,cmd,*flags)
        checks += 1
        assert not trace(state,cmd,*flags,valid=False)
        if cmd=="status":
            assert result == []
            continue
        if cmd=="resume":
            assert result is not None
            if state in ("L","P","A0","A1","A2","V"):
                end = result[-1][0] if result else state
                assert end == ("P" if prepare and state in ("L","P") else
                               "V" if pause else "done")
        elif cmd=="apply":
            assert (result is not None) == (state=="P")
        elif cmd=="commit":
            assert (result is not None) == (state=="V")
        elif cmd=="cancel":
            assert (result is not None) == (state=="L")
            if result: assert result == [("X","J"),("cancelled","cleanup")]
        elif cmd=="rollback":
            assert (result is not None) == (state in ("P","A0","A1","A2","V","R0","R1","R2"))
            if result and state in reverse:
                assert result[0]==("R0","J") and result[-1][0]=="restored"
                assert [s for s,io in result if io=="back"] == ["R1","R2"]
        if result and state in ("R0","R1","R2"):
            assert result[-1][0]=="restored" and all(io!="forward" for _,io in result)
        if result and state in ("C","B","X"):
            assert [io for _,io in result]==["cleanup"]
    for state in ("A2","V"):
        assert not trace(state,"resume",*flags,verified=False)
        assert not trace(state,"commit",*flags,verified=False)
        assert trace(state,"rollback",*flags,verified=False)[-1][0]=="restored"
    print("prepare",prepare,"pause",pause,"boundaries",steps)
print("state x command x policy cases",checks)
PY
LAB
