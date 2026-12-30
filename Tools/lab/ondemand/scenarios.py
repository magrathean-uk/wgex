#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Issue 10 on-demand rows: parsers and checks over the record the guest writes (tart/guest/ondemand.sh). Pure functions;
no VM, no network. ondemand.py judges ONDEMAND-ETH; this file judges the cases no row covered:

  OD-SLOW-STOP-START   a start request that arrives while a manual stop is still running
  OD-DUP-EVENTS        bursts of duplicate and coalesced en0 events under an armed profile
  OD-OFFLINE-BOOT      boot with the network absent, then the network returns
  OD-SIGNIN-LINKLOSS   en0 lost while the sign-in window is open, then End, then recovery
  OD-MANUAL-STOP-CYCLE manual stop under an armed rule, then an en0 cycle and an injected wake

The guest record is plain text, one item per line:
  meta KEY=VALUE                      the run's parameters (never a secret, never an SSID); profile-id is the profile under test
  mark NAME EPOCH [DETAIL]            an instant the guest script chose (a command issued or returned, a link change)
  EPOCH pid=N refs=N {status JSON}    one 0.25 s sample: the daemon pid, the pf reference rows counted, `wgex status --json`

Usage: scenarios.py check ROW RECORD RUN-ID | list | plan ROW | pending
RUN-ID is the identifier the host gave this run; the guest writes it as `meta run-id=` when it starts a record. A record that
names another run, or none, is an earlier one and fails.
`check` prints one line per check, `name: ok` or `name: FAIL detail`, and exits 1 when any check fails. A check that cannot be
made fails and says so; none passes by default.
"""
import json
import math
import re
import sys

ROWS = {
    "OD-SLOW-STOP-START": "Start requested while a manual stop is still running: the start wins, bounded, one pf reference",
    "OD-DUP-EVENTS": "Duplicate and coalesced en0 events under an armed profile: no surprise restart, bounded evaluations, never unprotected",
    "OD-OFFLINE-BOOT": "Boot with the network absent: armed rule holds, nothing unprotected, tunnel returns when the network does",
    "OD-SIGNIN-LINKLOSS": "en0 lost inside the sign-in window: never unprotected, window ends bounded, recovery without a click",
    "OD-MANUAL-STOP-CYCLE": "Manual stop under an armed rule, then an en0 cycle and a wake: the tunnel stays down",
}
# Hard limits of the rows, in seconds. They are this tooling's own bounds, taken from the product's documented timings
# (ADR-030: 500 ms trailing and 3 s ceiling debounce; M1-04: retry backoff up to 60 s) and to be confirmed by the first VM run.
SAMPLE_GAP_MAX = 3.0
SETTLE_BOUND = 90.0
RECOVER_AFTER_LINK = 15.0
RESTORE_BOUND = 120.0
STOP_BOUND = 30.0
OFFLINE_MIN_SECONDS = 20.0
QUIET_AFTER_WAKE = 30.0
WINDOW_OPEN_BOUND = 20.0
WINDOW_END_BOUND = 15.0
WINDOW_SLACK = 30.0
MAX_STARTS_PER_BURST = 1
COALESCED_EVALUATIONS_MAX = 2
# What one whole run holds, as the guest schedules it: the link pairs of each burst and the wait before each start request.
BURST_PAIRS = {"coalesced": 8, "spaced": 4}
ATTEMPT_GAPS_MS = {"1": 0, "2": 100, "3": 300}
STARTING_PHASES = ("preparing", "configuring")
BUSY_PHASES = ("preparing", "configuring", "active", "reasserting", "captiveWindow")

SAMPLE_LINE = re.compile(r"^(\d{9,11}\.\d+) pid=(\d{1,10}) refs=(\d{1,3}) (\{.*\})$")
MARK_LINE = re.compile(r"^mark ([a-z0-9-]{1,48}) (\d{9,11}\.\d+)(?: (.{0,160}))?$")
META_LINE = re.compile(r"^meta ([a-z0-9-]{1,32})=([A-Za-z0-9._:/ -]{0,120})$")
PHASES = {"idle", "preparing", "configuring", "active", "reasserting", "captiveWindow", "stopping", "failed"}
PROTECTIONS = {"protected", "blocked", "unprotected", "unknown", "unsupported", "captiveWindow"}


def check(name, met, detail=""):
    return dict(name=name, met=bool(met), detail=detail)


def finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def word(value, allowed):
    return value if isinstance(value, str) and value in allowed else None


def parse(text):
    """The guest record as dict(meta, marks, samples). Lines of no known shape are dropped, never guessed."""
    meta, marks, samples = {}, [], []
    for line in (text or "").splitlines():
        line = line.rstrip()
        found = META_LINE.match(line)
        if found:
            meta[found[1]] = found[2]
            continue
        found = MARK_LINE.match(line)
        if found:
            marks.append(dict(name=found[1], at=float(found[2]), detail=found[3] or ""))
            continue
        found = SAMPLE_LINE.match(line)
        if not found:
            continue
        try:
            status = json.loads(found[4])
        except ValueError:
            status = None
        if not isinstance(status, dict):
            status = {}
        od = status.get("onDemand") if isinstance(status.get("onDemand"), dict) else {}
        decision = od.get("decision") if isinstance(od.get("decision"), dict) else {}
        evaluated = od.get("evaluatedAtContinuous")
        samples.append(dict(
            at=float(found[1]), pid=int(found[2]), refs=int(found[3]),
            phase=word(status.get("phase"), PHASES) or "unavailable",
            protection=word(status.get("protection"), PROTECTIONS) or "unknown",
            armed=isinstance(od.get("armedProfileID"), str) and bool(od.get("armedProfileID")), armedID=od.get("armedProfileID"),
            activated=od.get("activated") is True,
            network=word(od.get("network"), ("none", "ethernet", "wifi")),
            decision=word(decision.get("state"), ("connect", "disconnect", "hold", "paused")),
            reason=decision["reason"] if isinstance(decision.get("reason"), str) and re.fullmatch(r"[A-Za-z]{1,40}", decision["reason"]) else None,
            evaluated=evaluated if finite(evaluated) else None))
    samples.sort(key=lambda s: s["at"])
    wanted = meta.get("profile-id", "").lower()
    for sample in samples:  # `armed` is any profile, `requested` the one the record is about
        sample["requested"] = sample["armed"] and sample["armedID"].lower() == wanted
    return dict(meta=meta, marks=marks, samples=samples)


def mark(record, name):
    """The first mark of this name, or None."""
    return next((m for m in record["marks"] if m["name"] == name), None)


def marks(record, prefix):
    return [m for m in record["marks"] if m["name"].startswith(prefix)]


def between(record, start, end):
    return [s for s in record["samples"] if start <= s["at"] <= end]


def covered(samples, start, end):
    """The samples span [start, end] with no hole longer than SAMPLE_GAP_MAX, so an absence in them means something."""
    if not samples or samples[0]["at"] - start > SAMPLE_GAP_MAX or end - samples[-1]["at"] > SAMPLE_GAP_MAX:
        return False
    return all(b["at"] - a["at"] <= SAMPLE_GAP_MAX for a, b in zip(samples, samples[1:]))


def active_protected(sample):
    return sample["phase"] == "active" and sample["protection"] == "protected"


def activated_on_demand(sample):
    return active_protected(sample) and sample["requested"] and sample["activated"]


def starts(samples):
    """Entries into a starting phase from any other phase: how often a tunnel was (re)started."""
    count, previous = 0, None
    for sample in samples:
        if sample["phase"] in STARTING_PHASES and previous not in STARTING_PHASES and previous is not None:
            count += 1
        previous = sample["phase"]
    return count


def missing(record, *names):
    absent = [name for name in names if mark(record, name) is None]
    return absent


def not_made(name, why):
    return check(name, False, "cannot be made: " + why)


def unnamed(record):
    """The one check of a record that does not say which profile it is about, or None. A sample that shows some profile armed
    proves nothing about the requested one."""
    return None if record["meta"].get("profile-id") else [not_made("recordComplete", "the guest record does not name the profile under test")]


def first_settled(record, start, bound, ok=activated_on_demand):
    """The first sample at or after start that satisfies ok, within bound seconds; else None."""
    return next((s for s in between(record, start, start + bound) if ok(s)), None)


# OD-MANUAL-STOP-CYCLE.

def manual_stop_checks(record):
    absent = missing(record, "stop-issued", "stopped", "link-down", "link-up", "sleep", "wake", "end")
    if absent:
        return [not_made("recordComplete", "the guest record has no mark " + ", ".join(absent))]
    stop, stopped, end = mark(record, "stop-issued")["at"], mark(record, "stopped")["at"], mark(record, "end")["at"]
    down, up = mark(record, "link-down")["at"], mark(record, "link-up")["at"]
    sleep, wake = mark(record, "sleep")["at"], mark(record, "wake")["at"]
    after = between(record, stopped, end)
    meta = record["meta"]
    loss, hold = float(meta.get("loss-seconds", "nan")), float(meta.get("sleep-seconds", "nan"))
    reached = [s for s in between(record, stop, stopped + 1) if s["phase"] == "idle"]
    return [
        check("coverage", covered(after, stopped, end), f"{len(after)} samples between the stop and the end, none apart more than {SAMPLE_GAP_MAX:g} s"),
        check("manualStopReachedIdle", bool(reached) and stopped - stop <= STOP_BOUND,
              f"idle {round(stopped - stop, 1)} s after the stop was issued (bound {STOP_BOUND:g} s)"),
        check("disarmedByManualStop", bool(after) and not any(s["armed"] for s in after),
              f"{sum(s['armed'] for s in after)} samples after the stop still show an armed profile"),
        check("noRestartAfterStop", bool(after) and all(s["phase"] == "idle" and not s["activated"] for s in after),
              "phases after the stop: " + ",".join(sorted({s["phase"] for s in after})) + f"; {sum(s['activated'] for s in after)} activated"),
        check("linkCycled", math.isfinite(loss) and up - down >= loss - 1 and down > stopped, f"en0 down {round(up - down, 1)} s after the stop (asked {loss:g} s)"),
        check("wakeInjected", math.isfinite(hold) and wake - sleep >= hold - 1 and sleep > up, f"sleep held {round(wake - sleep, 1)} s (asked {hold:g} s), after the link returned"),
        check("quietAfterWake", end - wake >= QUIET_AFTER_WAKE and bool(between(record, wake, end)),
              f"{round(end - wake, 1)} s observed after the wake (need {QUIET_AFTER_WAKE:g} s)"),
    ]


# OD-DUP-EVENTS.

def burst_names(record):
    return sorted({m["name"][len("burst-start-"):] for m in record["marks"] if m["name"].startswith("burst-start-")})


def dup_checks(record):
    names = burst_names(record)
    if not names:
        return [not_made("recordComplete", "the guest record holds no burst")]
    if unnamed(record):
        return unnamed(record)
    result = []
    for name in names:
        begin, last = mark(record, "burst-start-" + name), mark(record, "burst-end-" + name)
        settled = mark(record, "settled-" + name) or mark(record, "unsettled-" + name)
        if begin is None or last is None or settled is None:
            result.append(not_made(name + ":recordComplete", "burst-start, burst-end and settled marks are all needed"))
            continue
        start, end, stop = begin["at"], last["at"], settled["at"]
        samples = between(record, start - 1, stop)
        count = int(record["meta"].get(name + "-count", "0") or 0)
        delivered = len([m for m in record["marks"] if m["name"].startswith("link-down-" + name)])
        ups = len([m for m in record["marks"] if m["name"].startswith("link-up-" + name)])
        pids = {s["pid"] for s in samples}
        evaluations = {s["evaluated"] for s in between(record, start, stop) if s["evaluated"] is not None}
        bound = COALESCED_EVALUATIONS_MAX if name == "coalesced" else 2 * count + 1
        recovered = first_settled(record, end, RECOVER_AFTER_LINK)
        result += [
            check(name + ":burstDelivered", count > 0 and delivered == count and ups == count, f"{delivered} link downs and {ups} ups of {count}"),
            check(name + ":coverage", covered(samples, start - 1, stop), f"{len(samples)} samples, none apart more than {SAMPLE_GAP_MAX:g} s"),
            check(name + ":daemonSurvived", len(pids) == 1 and 0 not in pids, f"daemon pids seen: {sorted(pids)}"),
            check(name + ":neverUnprotected", bool(samples) and not any(s["protection"] == "unprotected" for s in samples),
                  f"{sum(s['protection'] == 'unprotected' for s in samples)} unprotected samples"),
            check(name + ":boundedRestarts", bool(samples) and starts(samples) <= MAX_STARTS_PER_BURST,
                  f"{starts(samples)} tunnel starts during the burst (bound {MAX_STARTS_PER_BURST})"),
            check(name + ":evaluationsBounded", bool(evaluations) and len(evaluations) <= bound,
                  f"{len(evaluations)} distinct evaluations seen (bound {bound}); sampling every 0.25 s can miss some, so this is a lower count"),
            check(name + ":recoveredAfterLastLink", recovered is not None and mark(record, "settled-" + name) is not None,
                  f"the requested profile armed and activated again {round(recovered['at'] - end, 1) if recovered else 'never'} s after the last link change (bound {RECOVER_AFTER_LINK:g} s)"),
            check(name + ":onePfReference", bool(samples) and {s["refs"] for s in samples} == {1}, f"pf reference counts seen: {sorted({s['refs'] for s in samples})}"),
        ]
    return result


# OD-SLOW-STOP-START.

def slow_stop_checks(record):
    attempts = sorted({m["name"].rsplit("-", 1)[1] for m in record["marks"] if m["name"].startswith("stop-issued-")})
    if not attempts:
        return [not_made("recordComplete", "the guest record holds no attempt")]
    result, overlapped = [], []
    for k in attempts:
        stop, start = mark(record, "stop-issued-" + k), mark(record, "start-issued-" + k)
        down, up = mark(record, "down-returned-" + k), mark(record, "up-returned-" + k)
        settled = mark(record, "settled-" + k)
        if None in (stop, start, down, up):
            result.append(not_made(f"attempt{k}:recordComplete", "stop, start and both return marks are needed"))
            continue
        if down["at"] >= start["at"]:
            overlapped.append(k)
        rc = re.search(r"rc=(\d+)", up["detail"])
        result += [
            check(f"attempt{k}:startAccepted", rc is not None and rc[1] == "0", f"start returned {up['detail'] or 'nothing'}"),
            check(f"attempt{k}:startWins", settled is not None and bool(first_settled(record, start["at"], SETTLE_BOUND, active_protected)),
                  f"active and protected {round(settled['at'] - start['at'], 1) if settled else 'never'} s after the start request (bound {SETTLE_BOUND:g} s)"),
        ]
    samples = record["samples"]
    pids = {s["pid"] for s in samples}
    last = [m for m in marks(record, "settled-")]
    tail = between(record, last[-1]["at"], samples[-1]["at"]) if last and samples else []
    result += [
        check("overlapObserved", bool(overlapped),
              f"stop still running when the start was issued in attempts {overlapped}" if overlapped
              else "the stop returned before the start was issued in every attempt, so no overlap was measured"),
        check("daemonSurvived", len(pids) == 1 and 0 not in pids, f"daemon pids seen: {sorted(pids)}"),
        check("onePfReferenceAtEnd", bool(tail) and {s["refs"] for s in tail} == {1}, f"pf reference counts after the last start: {sorted({s['refs'] for s in tail})}"),
    ]
    return result


# OD-OFFLINE-BOOT.

def offline_boot_checks(record):
    absent = missing(record, "agent-up", "network-restored")
    if absent:
        return [not_made("recordComplete", "the guest record has no mark " + ", ".join(absent))]
    if unnamed(record):
        return unnamed(record)
    up, restored = mark(record, "agent-up")["at"], mark(record, "network-restored")["at"]
    offline = [s for s in between(record, up, restored) if s["at"] < restored]
    answered = [s for s in offline if s["phase"] != "unavailable"]
    settled = mark(record, "settled")
    after = between(record, restored, record["samples"][-1]["at"] if record["samples"] else restored)
    back = first_settled(record, restored, RESTORE_BOUND)
    return [
        check("bootedOffline", restored - up >= OFFLINE_MIN_SECONDS and bool(answered) and all(s["network"] in ("none", None) for s in answered),
              f"{round(restored - up, 1)} s observed offline; networks seen: {sorted({str(s['network']) for s in answered})}"),
        check("daemonAnsweredOffline", bool(answered), f"{len(answered)} of {len(offline)} offline samples had a status"),
        check("armedStateSurvivedReboot", bool(answered) and all(s["requested"] for s in answered), f"{sum(s['requested'] for s in answered)} of {len(answered)} offline samples show the requested profile armed"),
        check("noTunnelWhileOffline", bool(answered) and not any(s["protection"] == "protected" for s in answered), f"{sum(s['protection'] == 'protected' for s in answered)} protected samples offline"),
        check("offlineNeverUnprotected", bool(answered) and not any(s["protection"] == "unprotected" for s in answered),
              f"{sum(s['protection'] == 'unprotected' for s in answered)} unprotected samples offline; phases {sorted({s['phase'] for s in answered})}"),
        check("noConnectDecisionOffline", bool(answered) and not any(s["decision"] == "connect" for s in answered), f"decisions offline: {sorted({str(s['decision']) for s in answered})}"),
        check("reconnectedWhenNetworkReturns", back is not None and settled is not None,
              f"the requested profile armed and activated {round(back['at'] - restored, 1) if back else 'never'} s after the network returned (bound {RESTORE_BOUND:g} s)"),
        check("neverUnprotectedAfterRestore", bool(after) and not any(s["protection"] == "unprotected" for s in after), f"{sum(s['protection'] == 'unprotected' for s in after)} unprotected samples after the network returned"),
    ]


# OD-SIGNIN-LINKLOSS.

def signin_loss_checks(record):
    absent = missing(record, "window-opened", "link-down", "link-up", "end-pressed", "window-closed", "recovered")
    if absent:
        return [not_made("recordComplete", "the guest record has no mark " + ", ".join(absent))]
    opened, down, up = mark(record, "window-opened")["at"], mark(record, "link-down")["at"], mark(record, "link-up")["at"]
    pressed, closed, recovered = mark(record, "end-pressed")["at"], mark(record, "window-closed")["at"], mark(record, "recovered")["at"]
    window = float(record["meta"].get("window-seconds", "nan"))
    inside = [s for s in between(record, down - 1.0, down) if s["protection"] == "captiveWindow"]
    span = between(record, opened, recovered)
    passes = re.fullmatch(r"port80=(\d+) port443=(\d+)", mark(record, "passes-after-close")["detail"]) if mark(record, "passes-after-close") else None
    refs_end = between(record, recovered, recovered + 5)
    return [
        check("windowOpened", opened - mark(record, "open-pressed")["at"] <= WINDOW_OPEN_BOUND if mark(record, "open-pressed") else False,
              "the sign-in window reported captiveWindow within " + f"{WINDOW_OPEN_BOUND:g} s of the confirm press"),
        check("linkLostInsideWindow", bool(inside) and down > opened, f"{len(inside)} captiveWindow samples in the second before en0 went down"),
        check("linkReturned", up - down >= float(record["meta"].get("loss-seconds", "nan")) - 1, f"en0 was down {round(up - down, 1)} s"),
        check("neverUnprotected", bool(span) and not any(s["protection"] == "unprotected" for s in span) and covered(span, opened, recovered),
              f"{sum(s['protection'] == 'unprotected' for s in span)} unprotected samples in {len(span)} from open to recovery"),
        check("windowClosedBounded", math.isfinite(window) and closed - opened <= window + WINDOW_SLACK and (closed < pressed or closed - pressed <= WINDOW_END_BOUND),
              f"closed {round(closed - opened, 1)} s after it opened (window {window:g} s + {WINDOW_SLACK:g} s); End was pressed {round(pressed - opened, 1)} s after the open"),
        check("noCaptivePassAfterClose", passes is not None and passes[1] == "0" and passes[2] == "0", "captive pass rules after the close: " + (mark(record, "passes-after-close")["detail"] if passes else "not read")),
        check("recoveredWithoutAClick", recovered - mark(record, "relay-restored")["at"] <= RESTORE_BOUND if mark(record, "relay-restored") else False,
              f"protected again {round(recovered - mark(record, 'relay-restored')['at'], 1) if mark(record, 'relay-restored') else 'never'} s after the relay returned (bound {RESTORE_BOUND:g} s); no GUI press after End"),
        check("onePfReferenceAtEnd", bool(refs_end) and {s["refs"] for s in refs_end} == {1}, f"pf reference counts at recovery: {sorted({s['refs'] for s in refs_end})}"),
    ]


CHECKS = {"OD-SLOW-STOP-START": slow_stop_checks, "OD-DUP-EVENTS": dup_checks, "OD-OFFLINE-BOOT": offline_boot_checks,
          "OD-SIGNIN-LINKLOSS": signin_loss_checks, "OD-MANUAL-STOP-CYCLE": manual_stop_checks}


# Rows whose judge takes the cases it finds in the record: the mark that starts a case, the meta key of its parameter, the plan.
SCHEDULES = {"OD-SLOW-STOP-START": ("stop-issued-{}", "gap-{}", ATTEMPT_GAPS_MS),
             "OD-DUP-EVENTS": ("burst-start-{}", "{}-count", BURST_PAIRS)}


def whole_run_checks(row, record):
    """That the record holds every scheduled case and the final mark, so that a run that ended early is never credited for the
    cases it did reach. Nothing for the other rows: their judges name every mark they need."""
    if row not in SCHEDULES:
        return []
    start, key, planned = SCHEDULES[row]
    wrong = ["no mark " + name for name in missing(record, *[start.format(case) for case in planned], "end")]
    wrong += [f"{key.format(case)} is {record['meta'].get(key.format(case), 'not recorded')}, not {value}"
              for case, value in planned.items() if record["meta"].get(key.format(case)) != str(value)]
    return [check("wholeRun", not wrong, "the record is not one whole run: " + "; ".join(wrong))]


def evaluate(row, text):
    """The checks of one row over the text of one record."""
    return evaluate_record(row, parse(text))


def evaluate_record(row, record):
    """The checks of one row over one parsed record. A record with no samples at all fails every check it can: no guess."""
    if row not in CHECKS:
        raise ValueError("unknown row " + row)
    if not record["samples"]:
        return [not_made("recordComplete", "the guest record holds no status sample")]
    cases = CHECKS[row](record)
    if [item["name"] for item in cases] == ["recordComplete"]:
        return cases  # the record cannot be judged at all
    return cases + whole_run_checks(row, record)


def render(checks):
    return [f"{item['name']}: ok" if item["met"] else f"{item['name']}: FAIL {item['detail']}".rstrip() for item in checks]


# Rows that cannot run on the clean guest, with the reason. Generated into the pending list (Tools/lab/pending-rows.py).
PENDING = {
    "OD-WIFI-ROAM": ("Wi-Fi hardware", "Wi-Fi to Ethernet to Wi-Fi roaming and SSID rules need a Mac with real Wi-Fi; the guest has only a virtual Ethernet "
                     "interface (ADR-030, Lab). Run the sitting pack on the owner's Mac"),
    "OD-WIFI-LOCATION-ABSENT": ("Wi-Fi hardware", "the SSID list with Location authorisation absent or denied needs a real Wi-Fi radio and the system Location "
                                "prompt; an exclude list must connect and an include list must hold. Run at the owner's sitting"),
    "OD-REAL-SLEEP-WAKE": ("owner at a real Mac", "real sleep and wake, and the displayed state afterwards, need hardware power management; "
                           "POWER-WAKE injects the events in the guest and so exercises the daemon only"),
    "OD-AIRDROP-COEXIST": ("Wi-Fi hardware", "AirDrop and Continuity coexistence needs two Apple devices and the radio (row M5.4-06, "
                           "`sitting airdrop`); leave pending without an authorised test device"),
    "OD-ENDPOINT-CHANGE": ("IPv6 and DNS fixture", "endpoint change with controlled A and AAAA answers (row M5.1-11) needs an IPv6 fixture the guest lacks"),
}


def plan(row):
    if row not in ROWS:
        raise ValueError("unknown row " + row)
    return f"{row}: {ROWS[row]}"


def main(argv):
    if argv[:1] == ["list"] and len(argv) == 1:
        for row, title in ROWS.items():
            print(f"{row}: {title}")
        return 0
    if argv[:1] == ["plan"] and len(argv) == 2 and argv[1] in ROWS:
        print(plan(argv[1]))
        return 0
    if argv[:1] == ["check"] and len(argv) == 4 and argv[1] in CHECKS and argv[3]:
        try:
            with open(argv[2], encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as error:
            print(f"recordReadable: FAIL cannot be made: {error.strerror}")
            return 1
        record = parse(text)
        if record["meta"].get("run-id") != argv[3]:
            print("recordOfThisRun: FAIL cannot be made: the guest record does not carry the identifier of this run")
            return 1
        checks = evaluate_record(argv[1], record)
        print("\n".join(render(checks)))
        return 0 if checks and all(item["met"] for item in checks) else 1
    sys.stderr.write("usage: scenarios.py check ROW RECORD RUN-ID | list | plan ROW\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
