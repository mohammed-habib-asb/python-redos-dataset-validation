#!/usr/bin/env python3
"""Reproducible, bounded screening of Python re patterns from a two-column CSV.

The generated inputs are heuristic candidates derived from repeat nodes in each
regular expression. A lack of slowdown is NOT proof that a pattern is safe.
"""
import argparse, base64, csv, json, os, platform, re, subprocess, sys, tempfile, time, uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

try:
    from re import _parser as parser
    from re import _constants as C
except Exception as exc:
    raise RuntimeError("This script requires a CPython version exposing re._parser") from exc

REPEAT_OPS = {C.MAX_REPEAT, C.MIN_REPEAT}
if hasattr(C, "POSSESSIVE_REPEAT"):
    REPEAT_OPS.add(C.POSSESSIVE_REPEAT)

LENGTHS = [8, 12, 16, 20, 24, 32, 48, 64]
SUFFIXES = ["!", "\\n"]  # second entry is converted to a real newline in worker
MAX_REPEAT_NODES = 3
MAX_SAMPLES_PER_NODE = 1
CASE_TIMEOUT_SECONDS = 0.50
SLOW_OBSERVATION_SECONDS = 0.20  # resource stop only; not a universal ReDoS threshold
MAX_CONCURRENT_WORKERS = 1


def _category_samples(cat):
    mp = {
        C.CATEGORY_DIGIT: ["0", "1", "7"],
        C.CATEGORY_NOT_DIGIT: ["a", "_", "!"],
        C.CATEGORY_SPACE: [" ", "\\t"],
        C.CATEGORY_NOT_SPACE: ["a", "0", "!"],
        C.CATEGORY_WORD: ["a", "0", "_"],
        C.CATEGORY_NOT_WORD: ["!", "-", " "],
        C.CATEGORY_LINEBREAK: ["\\n"],
        C.CATEGORY_NOT_LINEBREAK: ["a", "0", "!"],
    }
    return mp.get(cat, ["a"])


def _in_samples(items):
    negated = bool(items and items[0][0] is C.NEGATE)
    positives = items[1:] if negated else items
    result = []
    for op, av in positives:
        if op is C.LITERAL:
            result.append(chr(av))
        elif op is C.RANGE:
            lo, hi = av
            for n in [lo, (lo + hi) // 2, hi]:
                if lo <= n <= hi:
                    result.append(chr(n))
        elif op is C.CATEGORY:
            result.extend(_category_samples(av))
    if negated:
        pool = ["a", "0", "_", " ", "!", "-", "z", "9"]
        result = [ch for ch in pool if ch not in result]
    return list(dict.fromkeys(result))[:MAX_SAMPLES_PER_NODE] or ["a"]


def token_sequence_contains_any(tokens, depth=0):
    if depth > 18:
        return False
    for op, av in tokens:
        if op is C.ANY:
            return True
        if op is C.SUBPATTERN and token_sequence_contains_any(av[-1], depth + 1):
            return True
        if op in REPEAT_OPS and token_sequence_contains_any(av[2], depth + 1):
            return True
        if op is C.BRANCH and any(token_sequence_contains_any(b, depth + 1) for b in av[1]):
            return True
        if op in (C.ASSERT, C.ASSERT_NOT) and token_sequence_contains_any(av[1], depth + 1):
            return True
    return False


def samples_for_token(op, av, depth=0):
    if depth > 18:
        return [""]
    if op is C.LITERAL:
        return [chr(av)]
    if op is C.NOT_LITERAL:
        return ["a" if av != ord("a") else "b"]
    if op is C.ANY:
        return ["a"]  # Python dot excludes newline unless DOTALL is active
    if op is C.IN:
        return _in_samples(av)
    if op is C.CATEGORY:
        return _category_samples(av)
    if op is C.SUBPATTERN:
        return samples_for_sequence(av[-1], depth + 1)
    if op is C.BRANCH:
        branches = av[1]
        out = []
        # If one branch contains dot, choose a representative character from
        # another branch first: it is likely to overlap with dot and expose
        # ambiguity (e.g. (.|[xyz])+ should try x, not an unrelated a).
        has_any_branch = any(token_sequence_contains_any(b, depth + 1) for b in branches)
        if has_any_branch:
            for branch in branches:
                if not token_sequence_contains_any(branch, depth + 1):
                    for sample in samples_for_sequence(branch, depth + 1):
                        if sample and "\n" not in sample:
                            out.append(sample)
        for branch in branches:
            out.extend(samples_for_sequence(branch, depth + 1))
            if len(out) >= MAX_SAMPLES_PER_NODE:
                break
        return list(dict.fromkeys(out))[:MAX_SAMPLES_PER_NODE] or [""]
    if op in REPEAT_OPS:
        min_count, max_count, child = av
        body_samples = samples_for_sequence(child, depth + 1)
        # For a nested optional quantifier (?, {0,1}), prefer the empty case;
        # this often creates the ambiguous failing input needed for backtracking.
        if min_count == 0 and max_count == 1:
            return [""] + body_samples
        return [sample * max(1, int(min_count)) for sample in body_samples]
    if op in (C.AT, C.ASSERT, C.ASSERT_NOT):
        return [""]
    if op is C.GROUPREF:
        return ["a"]
    # Other constructs are zero-width or not necessary for a candidate seed.
    return [""]


def samples_for_sequence(tokens, depth=0):
    samples = [""]
    for op, av in tokens:
        choices = samples_for_token(op, av, depth + 1)
        expanded = []
        for prefix in samples:
            for item in choices:
                expanded.append(prefix + item)
                if len(expanded) >= MAX_SAMPLES_PER_NODE:
                    break
            if len(expanded) >= MAX_SAMPLES_PER_NODE:
                break
        samples = expanded or samples
    return list(dict.fromkeys(s for s in samples if s))[:MAX_SAMPLES_PER_NODE] or [""]


def collect_repeat_nodes(tokens, path="root", depth=0, out=None):
    if out is None:
        out = []
    if depth > 30:
        return out
    for idx, (op, av) in enumerate(tokens):
        p = f"{path}/{idx}:{op}"
        if op in REPEAT_OPS:
            min_count, max_count, child = av
            out.append({
                "path": p,
                "min": int(min_count),
                "max": "INF" if max_count == C.MAXREPEAT else int(max_count),
                "body": child,
                "depth": depth,
            })
            collect_repeat_nodes(child, p, depth + 1, out)
        elif op is C.SUBPATTERN:
            collect_repeat_nodes(av[-1], p, depth + 1, out)
        elif op is C.BRANCH:
            for bidx, branch in enumerate(av[1]):
                collect_repeat_nodes(branch, p + f"/branch{bidx}", depth + 1, out)
        elif op is C.IN:
            continue
        elif op in (C.ASSERT, C.ASSERT_NOT):
            collect_repeat_nodes(av[1], p + "/assert", depth + 1, out)
    return out


def generate_candidates(pattern):
    parsed = parser.parse(pattern, 0)
    nodes = collect_repeat_nodes(parsed.data)
    # Use one suffix chosen from the parsed structure. Newline is useful when
    # dot-wildcards are present (default Python dot does not match newline);
    # otherwise ! is a deterministic failing terminator for many patterns.
    suffix_label, suffix = ("newline", "\n") if token_sequence_contains_any(parsed.data) else ("bang", "!")
    candidates, seen = [], set()
    for node in nodes[:MAX_REPEAT_NODES]:
        samples = samples_for_sequence(node["body"])
        unit = next((s for s in samples if s), "")
        if not unit:
            continue
        key = (node["path"], unit, suffix)
        if key in seen:
            continue
        seen.add(key)
        candidates.append({
            "candidate_id": len(candidates) + 1,
            "repeat_node": node["path"],
            "repeat_min": node["min"],
            "repeat_max": node["max"],
            "sample_variant": 1,
            "unit": unit,
            "suffix_label": suffix_label,
            "suffix": suffix,
        })
    return nodes, candidates


WORKER_CODE = r'''import json, re, sys, time
payload=json.load(open(sys.argv[1],encoding="utf-8"))
log_path=sys.argv[2]
def emit(obj):
    with open(log_path,"a",encoding="utf-8") as f:
        f.write(json.dumps(obj,ensure_ascii=False)+"\n"); f.flush()
pattern=payload["pattern"]
try:
    compiled=re.compile(pattern)
except Exception as e:
    emit({"event":"COMPILE_ERROR","error":repr(e)})
    raise SystemExit(0)
count=0
slow_seen=False
for cand in payload["candidates"]:
    for n in payload["lengths"]:
        subject=cand["unit"]*n+cand["suffix"]
        start=time.perf_counter()
        emit({"event":"START","candidate_id":cand["candidate_id"],"repeat_node":cand["repeat_node"],"unit":cand["unit"],"suffix_label":cand["suffix_label"],"repeat_count":n,"input_length":len(subject),"attack_input_repr":repr(subject)})
        try:
            m=compiled.search(subject)
            elapsed=time.perf_counter()-start
            emit({"event":"DONE","candidate_id":cand["candidate_id"],"repeat_node":cand["repeat_node"],"unit":cand["unit"],"suffix_label":cand["suffix_label"],"repeat_count":n,"input_length":len(subject),"attack_input_repr":repr(subject),"elapsed_seconds":elapsed,"match_found":m is not None,"match_start":m.start() if m else None,"match_end":m.end() if m else None,"status":"COMPLETED"})
            count+=1
            if elapsed >= payload["slow_stop_seconds"]:
                slow_seen=True
                emit({"event":"STOP_SLOW","reason":"Resource stop after a slow completed match; this cutoff is operational, not a universal ReDoS threshold."})
                raise SystemExit(0)
        except SystemExit:
            raise
        except Exception as e:
            elapsed=time.perf_counter()-start
            emit({"event":"ERROR","candidate_id":cand["candidate_id"],"repeat_node":cand["repeat_node"],"repeat_count":n,"input_length":len(subject),"attack_input_repr":repr(subject),"elapsed_seconds":elapsed,"error":repr(e)})
            raise SystemExit(0)
emit({"event":"FINISHED","completed_cases":count,"slow_observed":slow_seen})
'''


def run_one_match_isolated(compiled, pattern, cand, repeat_count):
    """Run exactly one regex search in a killable forked process."""
    import signal
    subject = cand["unit"] * repeat_count + cand["suffix"]
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(read_fd)
            start = time.perf_counter()
            match = compiled.search(subject)
            elapsed = time.perf_counter() - start
            result = {
                "status": "COMPLETED", "elapsed_seconds": elapsed,
                "match_found": match is not None,
                "match_start": match.start() if match else None,
                "match_end": match.end() if match else None,
            }
            payload = json.dumps(result).encode("utf-8")
            os.write(write_fd, payload)
        except BaseException as e:
            try: os.write(write_fd, json.dumps({"status":"ERROR","error":repr(e)}).encode("utf-8"))
            except Exception: pass
        finally:
            try: os.close(write_fd)
            except Exception: pass
        os._exit(0)

    os.close(write_fd)
    deadline = time.monotonic() + CASE_TIMEOUT_SECONDS
    timed_out = False
    while True:
        waited, _ = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            break
        if time.monotonic() >= deadline:
            timed_out = True
            try: os.kill(pid, signal.SIGKILL)
            except ProcessLookupError: pass
            os.waitpid(pid, 0)
            break
        time.sleep(0.001)
    try:
        with os.fdopen(read_fd, "rb") as f:
            raw = f.read()
    except Exception:
        raw = b""
    if timed_out:
        return {"status":"CASE_TIMEOUT","elapsed_seconds":None,"timeout_limit_seconds":CASE_TIMEOUT_SECONDS,"match_found":None,"match_start":None,"match_end":None}
    try:
        result=json.loads(raw.decode("utf-8")) if raw else {"status":"WORKER_NO_RESULT"}
    except Exception as e:
        result={"status":"WORKER_RESULT_ERROR","error":repr(e)}
    result.setdefault("timeout_limit_seconds", CASE_TIMEOUT_SECONDS)
    return result


def run_worker(index, row, work_dir):
    pattern = row["Sentence"]
    base = {"row_id": index + 1, "pattern": pattern, "original_label": row["Label"]}
    try:
        compiled = re.compile(pattern)
    except Exception as e:
        return {**base, "summary_status": "COMPILE_ERROR", "compile_error": repr(e), "repeat_node_count": 0, "candidate_count": 0, "completed_case_count": 0, "case_records": []}
    try:
        nodes, candidates = generate_candidates(pattern)
    except Exception as e:
        return {**base, "summary_status": "CANDIDATE_GENERATION_ERROR", "generator_error": repr(e), "repeat_node_count": 0, "candidate_count": 0, "completed_case_count": 0, "case_records": []}
    if not candidates:
        return {**base, "summary_status": "NO_REPEAT_CANDIDATE", "compile_error": "", "repeat_node_count": len(nodes), "candidate_count": 0, "completed_case_count": 0, "case_records": []}

    cand = candidates[0]
    cases = []
    timeout_case = None
    slow_case = None
    for n in LENGTHS:
        result = run_one_match_isolated(compiled, pattern, cand, n)
        case = {
            "event": "CASE", "row_id": index + 1, "candidate_id": cand["candidate_id"],
            "repeat_node": cand["repeat_node"], "unit": cand["unit"],
            "suffix_label": cand["suffix_label"], "repeat_count": n,
            "input_length": len(cand["unit"] * n + cand["suffix"]),
            "attack_input_repr": repr(cand["unit"] * n + cand["suffix"]),
            "elapsed_seconds": result.get("elapsed_seconds"),
            "timeout_limit_seconds": result.get("timeout_limit_seconds", CASE_TIMEOUT_SECONDS),
            "match_found": result.get("match_found"),
            "match_start": result.get("match_start"), "match_end": result.get("match_end"),
            "status": result.get("status"), "error": result.get("error", ""),
        }
        cases.append(case)
        if result.get("status") == "CASE_TIMEOUT":
            timeout_case = case
            break
        if result.get("status") != "COMPLETED":
            break
        if result.get("elapsed_seconds", 0) >= SLOW_OBSERVATION_SECONDS:
            slow_case = case
            break

    completed = [c for c in cases if c["status"] == "COMPLETED"]
    times = [c["elapsed_seconds"] for c in completed]
    if timeout_case:
        status = "CASE_TIMEOUT"
    elif slow_case:
        status = "SLOW_BEHAVIOR_OBSERVED"
    elif len(completed) == len(LENGTHS):
        status = "TESTED_NO_CLEAR_SLOWDOWN"
    else:
        status = "PARTIAL_OR_WORKER_ERROR"
    return {
        **base, "summary_status": status, "compile_error": "",
        "repeat_node_count": len(nodes), "candidate_count": len(candidates),
        "completed_case_count": len(completed),
        "max_observed_seconds": max(times) if times else None,
        "mean_observed_seconds": (sum(times)/len(times)) if times else None,
        "slowest_case": max(completed, key=lambda c: c.get("elapsed_seconds", 0)) if completed else None,
        "slow_case": slow_case, "timeout_case": timeout_case,
        "case_records": cases,
    }


def get_machine_info():
    mem_total = None
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemTotal:'):
                mem_total = round(int(line.split()[1]) / 1024, 1)
                break
    except Exception: pass
    cpu_model = platform.processor() or None
    try:
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            if line.lower().startswith('model name'):
                cpu_model = line.split(':',1)[1].strip(); break
    except Exception: pass
    return {
        "python": sys.version.replace("\n", " "),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_model": cpu_model,
        "logical_cpu_count": os.cpu_count(),
        "visible_memory_total_mb": mem_total,
        "regex_engine": "CPython re (stdlib)",
        "matching_operation": "re.Pattern.search",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input_csv")
    ap.add_argument("--outdir", default="/mnt/data/regex3_4_dynamic_validation")
    args = ap.parse_args()
    input_path = Path(args.input_csv)
    outdir = Path(args.outdir); outdir.mkdir(parents=True, exist_ok=True)
    tempdir = outdir / "worker_temp"; tempdir.mkdir(exist_ok=True)
    with input_path.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows or not {"Sentence", "Label"}.issubset(rows[0].keys()):
        raise SystemExit("Expected CSV columns: Sentence, Label")

    # Sequential forked isolation avoids interpreter-startup overhead and keeps
    # the CPU/memory load bounded. Results remain in the original dataset order.
    results = []
    for i, row in enumerate(rows):
        try:
            result = run_worker(i, row, str(tempdir))
        except Exception as e:
            result = {"row_id":i+1,"pattern":row.get("Sentence",""),"original_label":row.get("Label",""),"summary_status":"HARNESS_ERROR","compile_error":"","repeat_node_count":0,"candidate_count":0,"completed_case_count":0,"max_observed_seconds":None,"mean_observed_seconds":None,"case_records":[],"raw_events":[],"worker_stderr":repr(e)}
        results.append(result)
        if (i + 1) % 50 == 0:
            print(f"Processed {i+1}/{len(rows)} patterns", flush=True)

    summary_path = outdir / "regex3_4_dynamic_pattern_summary.csv"
    summary_fields = ["row_id","pattern","original_label","summary_status","repeat_node_count","candidate_count","completed_case_count","max_observed_seconds","mean_observed_seconds","slowest_input_repr","slowest_input_seconds","slowest_repeat_count","slow_input_repr","slow_input_seconds","slow_repeat_count","timeout_input_repr","timeout_repeat_count","timeout_limit_seconds","compile_error","generator_error","worker_stderr","label_interpretation"]
    case_path = outdir / "regex3_4_dynamic_case_log.csv"
    case_fields = ["row_id","pattern","original_label","candidate_id","repeat_node","unit","suffix_label","repeat_count","input_length","attack_input_repr","elapsed_seconds","timeout_limit_seconds","match_found","match_start","match_end","status","error"]
    with summary_path.open("w",encoding="utf-8-sig",newline="") as fsum, case_path.open("w",encoding="utf-8-sig",newline="") as fcase:
        sw=csv.DictWriter(fsum,fieldnames=summary_fields); sw.writeheader()
        cw=csv.DictWriter(fcase,fieldnames=case_fields); cw.writeheader()
        for r in results:
            slowest=r.get("slowest_case") or {}
            slow_case=r.get("slow_case") or {}
            timeout_case=r.get("timeout_case") or {}
            lab=str(r.get("original_label", ""))
            st=r.get("summary_status")
            if st == "SLOW_BEHAVIOR_OBSERVED":
                interpretation = ("Original positive; generated candidate completed slowly (>= operational 0.20s stop), supporting further review but not proving asymptotic complexity." if lab=="1" else "Original negative; unexpected slow execution observed (priority review).")
            elif st == "CASE_TIMEOUT":
                interpretation = ("Original positive; an input exceeded the isolated 0.50s per-match budget (slow behavior supported; exact runtime not recorded)." if lab=="1" else "Original negative; an input exceeded the isolated 0.50s per-match budget (priority review; confirm candidate relevance).")
            elif st=="TESTED_NO_CLEAR_SLOWDOWN":
                interpretation = ("Original positive; generated candidates did not reproduce clear slowdown (original positive needs a tailored attack-input review)." if lab=="1" else "Original negative; no clear slowdown observed in this bounded candidate search (not proof of safety).")
            elif st=="NO_REPEAT_CANDIDATE":
                interpretation = "No repeat-based candidate generated; this screening cannot establish runtime safety."
            else:
                interpretation = "Inconclusive; inspect error or incomplete worker record."
            sw.writerow({
                "row_id":r.get("row_id"),"pattern":r.get("pattern"),"original_label":lab,"summary_status":st,
                "repeat_node_count":r.get("repeat_node_count"),"candidate_count":r.get("candidate_count"),"completed_case_count":r.get("completed_case_count",0),
                "max_observed_seconds":r.get("max_observed_seconds"),"mean_observed_seconds":r.get("mean_observed_seconds"),
                "slowest_input_repr":slowest.get("attack_input_repr"),"slowest_input_seconds":slowest.get("elapsed_seconds"),"slowest_repeat_count":slowest.get("repeat_count"),
                "slow_input_repr":slow_case.get("attack_input_repr"),"slow_input_seconds":slow_case.get("elapsed_seconds"),"slow_repeat_count":slow_case.get("repeat_count"),
                "timeout_input_repr":timeout_case.get("attack_input_repr"),"timeout_repeat_count":timeout_case.get("repeat_count"),"timeout_limit_seconds":timeout_case.get("timeout_limit_seconds"),
                "compile_error":r.get("compile_error",""),"generator_error":r.get("generator_error",""),"worker_stderr":r.get("worker_stderr",""),"label_interpretation":interpretation})
            for c in r.get("case_records",[]):
                cw.writerow({"row_id":r.get("row_id"),"pattern":r.get("pattern"),"original_label":lab,"candidate_id":c.get("candidate_id"),"repeat_node":c.get("repeat_node"),"unit":c.get("unit"),"suffix_label":c.get("suffix_label"),"repeat_count":c.get("repeat_count"),"input_length":c.get("input_length"),"attack_input_repr":c.get("attack_input_repr"),"elapsed_seconds":c.get("elapsed_seconds"),"timeout_limit_seconds":c.get("timeout_limit_seconds"),"match_found":c.get("match_found"),"match_start":c.get("match_start"),"match_end":c.get("match_end"),"status":c.get("status"),"error":c.get("error")})
    metadata = {
        "input_file": input_path.name,
        "input_rows": len(rows),
        "input_columns": list(rows[0].keys()),
        "label_counts": {k:sum(str(r.get('Label'))==k for r in rows) for k in sorted(set(str(r.get('Label')) for r in rows))},
        "unique_patterns": len(set(r.get("Sentence","") for r in rows)),
        "machine": get_machine_info(),
        "method": {
            "input_operation":"re.search / compiled_pattern.search, matching the user's described test style",
            "candidate_generation":"Deterministic heuristic: parse regex with CPython re parser, find repeat nodes, generate representative strings from repeat bodies, repeat them at lengths 8,12,16,20,24,28,32,40,48,56,64, then append ! or newline.",
            "per_match_timeout_seconds":CASE_TIMEOUT_SECONDS,
            "execution_model":"Sequential os.fork worker per individual regex search; parent kills a single match worker at its per-match timeout.",
            "operational_slow_stop_seconds":SLOW_OBSERVATION_SECONDS,
            "important_limitation":"A generated candidate search is not exhaustive. No slowdown observed is not proof that a pattern is safe. The 0.20s cutoff is only a resource stop, not a universal vulnerability threshold.",
            "label_policy":"Original labels are preserved and never overwritten by this script."
        },
        "output_files":[summary_path.name,case_path.name]
    }
    (outdir/"run_metadata.json").write_text(json.dumps(metadata,ensure_ascii=False,indent=2),encoding="utf-8")
    readme = f'''Dynamic screening report for {input_path.name}\n\nInput rows: {len(rows)}\nSummary CSV: {summary_path.name}\nCase log CSV: {case_path.name}\n\nMethod:\n- Python standard-library re; compiled_pattern.search() (same operation as re.search).\n- The script parses each regex and identifies repeat nodes. For each repeat body it generates representative strings, repeats each unit at counts {LENGTHS}, and appends either ! or a newline.\n- Each individual regex search is isolated in a forked worker process with a {CASE_TIMEOUT_SECONDS}s per-match wall-clock budget. Completed-match timing >= {SLOW_OBSERVATION_SECONDS}s stops further tests for that regex as a resource safeguard only.\n- The original Label column is copied unchanged.\n\nInterpretation cautions:\n1. The generated inputs are heuristic candidates, not guaranteed optimal attack strings.\n2. No slowdown observed is NOT proof that a regex is safe.\n3. A slow case or worker timeout is evidence requiring review; it is not by itself a formal proof of exponential complexity or application-level exploitability.\n4. Runtime depends on Python version, machine load, and hardware. The current run metadata records the environment.\n5. The labels should not be silently relabelled from this screening.\n'''
    (outdir/"README.txt").write_text(readme,encoding="utf-8")
    # Keep the per-pattern temp worker logs out of deliverables; metadata and CSV logs contain the audit trail.
    print(json.dumps({"summary":str(summary_path),"cases":str(case_path),"metadata":str(outdir/"run_metadata.json"),"readme":str(outdir/"README.txt"),"n":len(rows)},ensure_ascii=False))

if __name__ == "__main__":
    if len(sys.argv)>1 and sys.argv[1]=="--worker":
        raise SystemExit("worker entry is invoked with the generated worker script")
    main()
