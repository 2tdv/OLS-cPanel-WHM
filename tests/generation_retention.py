#!/usr/bin/python3
"""Generation retention of build/vm-qualification/ols_generation.py, the same cases as the Rust activator's tests
(broker/src/activator/generation/tests.rs): temporary state directory, no services, no network."""
import json
import os
import pathlib
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build/vm-qualification"))
import ols_generation as a

a.served = lambda timeout=1.0: None
a.running = a.ols_running = lambda: False


def state(temp):
    a.STATE = temp
    a.GEN_ROOT, a.JOURNAL, a.VALIDATIONS = temp + "/generations", temp + "/journal", temp + "/validations"
    a.ACTIVE, a.LOCK = temp + "/active", temp + "/activation.lock"
    for path in (a.GEN_ROOT, a.JOURNAL, a.VALIDATIONS):
        os.makedirs(path)


def generation(name, age):
    os.makedirs(f"{a.GEN_ROOT}/{name}/marker")
    pathlib.Path(f"{a.VALIDATIONS}/{name}.json").write_text("{}")
    modified = time.time() - age
    os.utime(f"{a.GEN_ROOT}/{name}", (modified, modified))


def tx(seq, new, previous, state):
    record = {"id": f"t{seq}", "seq": seq, "new": new, "previous": previous, "state": state}
    pathlib.Path(f"{a.JOURNAL}/t{seq}.json").write_text(json.dumps(record))


def present():
    return sorted(os.listdir(a.GEN_ROOT))


with tempfile.TemporaryDirectory() as temp:
    state(temp)
    for i in range(30):
        generation(f"g{i:02}", 3000 - i)
    a.switch("g02")
    tx(1, "g02", "g01", "committed")
    tx(2, "g05", "g02", "committed")
    tx(3, "g07", "g03", "switched")
    tx(4, "g08", "g04", "aborted")
    os.makedirs(f"{a.GEN_ROOT}/.staging-x")
    os.makedirs(f"{a.GEN_ROOT}/.pruned-old/marker")
    removed = a.prune_locked()
    expected = ["g01", "g02", "g03", "g05", "g07", ".staging-x"] + [f"g{i:02}" for i in range(15, 30)]
    assert present() == sorted(expected), present()
    assert len(removed) == 10, removed
    assert not os.path.exists(f"{a.VALIDATIONS}/g00.json") and os.path.exists(f"{a.VALIDATIONS}/g01.json")
    assert a.prune_locked() == []

with tempfile.TemporaryDirectory() as temp:
    state(temp)
    for name, days in [("active", 20), ("previous", 19), ("old", 8), ("recent", 6)]:
        generation(name, days * 86400)
    a.switch("active")
    tx(1, "active", "previous", "committed")
    assert a.prune_locked() == ["old"]
    pathlib.Path(f"{a.JOURNAL}/bad.json").write_text("{broken")
    old = time.time() - 9 * 86400
    os.utime(f"{a.GEN_ROOT}/recent", (old, old))
    try:
        a.prune_locked()
        raise AssertionError("an unreadable journal must remove nothing")
    except ValueError:
        pass
    assert "recent" in present()

# Every activation applies retention, whatever its outcome.
with tempfile.TemporaryDirectory() as temp:
    state(temp)
    for i in range(25):
        generation(f"old{i:02}", 1000 - i)
    assert a.activate("old24")["result"] == "refused"
    assert len(present()) == a.KEEP_GENERATIONS, present()

print("Generation retention checks passed.")
