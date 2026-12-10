#!/usr/bin/env python3
"""Label-blind, bounded dynamic screening of regex3(4).csv.
The Label column is joined only after all pattern tests have finished.
"""
import csv, hashlib, json, os, platform, re, subprocess, sys, time
from pathlib import Path
import redos_dynamic_validation as gen

BASE_DIR = Path(__file__).resolve().parent
SOURCE = BASE_DIR.parent/'dataset'/'regex3(4).csv'
OUT = BASE_DIR/'regex3_4_uniform_dynamic_validation_v3'
OUT.mkdir(exist_ok=True)
CHECKPOINT = OUT/'progress.jsonl'
gen.MAX_SAMPLES_PER_NODE = 4
LENGTHS = [8, 12, 16, 20, 24, 32, 48, 64]
SUFFIXES = [('bang','!'),('newline','\n'),('hash','#'),('tilde','~'),('nul','\x00')]
CASE_TIMEOUT = 0.50
SLOW_CUTOFF = 0.05  # operational screening cutoff, not a universal ReDoS threshold
MAX_NODES = 3
CHILD_CODE = r'''import json,re,sys,time
p=json.loads(sys.stdin.read())
t=time.perf_counter()
try:
 m=re.compile(p['pattern']).search(p['subject'])
 print(json.dumps({'status':'COMPLETED','elapsed_seconds':time.perf_counter()-t,'match_found':m is not None,'match_start':m.start() if m else None,'match_end':m.end() if m else None}))
except BaseException as e:
 print(json.dumps({'status':'ERROR','error':repr(e)}))
'''

def one_search(pattern, subject):
    payload=json.dumps({'pattern':pattern,'subject':subject},ensure_ascii=True)
    t0=time.monotonic()
    try:
        cp=subprocess.run([sys.executable,'-I','-S','-c',CHILD_CODE],input=payload,text=True,
                          capture_output=True,timeout=CASE_TIMEOUT)
        wall=time.monotonic()-t0
        try: out=json.loads(cp.stdout.strip().splitlines()[-1])
        except Exception: out={'status':'WORKER_RESULT_ERROR','error':(cp.stderr or cp.stdout or 'no result')[-1000:]}
        out['parent_wall_seconds']=wall
        out['timeout_limit_seconds']=CASE_TIMEOUT
        return out
    except subprocess.TimeoutExpired:
        return {'status':'CASE_TIMEOUT','elapsed_seconds':None,'match_found':None,
                'parent_wall_seconds':time.monotonic()-t0,'timeout_limit_seconds':CASE_TIMEOUT}

def write_progress(obj):
    with CHECKPOINT.open('a',encoding='utf-8') as f:
        f.write(json.dumps(obj,ensure_ascii=False)+'\n')
        f.flush()

def write_csv(path, rows):
    if not rows:
        path.write_text('',encoding='utf-8')
        return
    fields=[]
    for row in rows:
        for key in row:
            if key not in fields: fields.append(key)
    with path.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore')
        w.writeheader(); w.writerows(rows)

def uniform_candidates(pattern):
    """Derive multiple representative units from AST, without consulting labels."""
    parsed = gen.parser.parse(pattern, 0)
    nodes = gen.collect_repeat_nodes(parsed.data)
    candidates = []
    seen = set()
    for node_idx, node in enumerate(nodes[:MAX_NODES], start=1):
        samples = gen.samples_for_sequence(node['body'])
        for sample_idx, unit in enumerate(samples[:4], start=1):
            if not unit:
                continue
            key = (node['path'], unit)
            if key in seen:
                continue
            seen.add(key)
            candidates.append({
                'candidate_id': len(candidates)+1,
                'repeat_node': node['path'],
                'unit': unit,
                'sample_variant': sample_idx,
            })
    return nodes, candidates


def main():
    with SOURCE.open('r',encoding='utf-8-sig',newline='') as f:
        source_rows=list(csv.DictReader(f))
    if len(source_rows)!=432 or not {'Sentence','Label'}.issubset(source_rows[0]):
        raise RuntimeError('Unexpected source CSV structure')

    done={}; all_cases=[]; all_candidates=[]
    if CHECKPOINT.exists():
        for line in CHECKPOINT.read_text(encoding='utf-8').splitlines():
            try:
                x=json.loads(line); rid=int(x['summary']['row_id'])
                done[rid]=x['summary']; all_cases.extend(x.get('cases',[]))
                if x.get('candidate'): all_candidates.append(x['candidate'])
            except Exception: pass

    start=time.monotonic()
    for rid, src in enumerate(source_rows,1):
        if rid in done: continue
        pattern=src['Sentence']  # No label is read during generation or testing.
        local_cases=[]; selected=None; status='NO_FAILING_INPUT_CANDIDATE'
        max_elapsed=None; node_count=0; candidate_count=0; tested_nodes=0
        try:
            re.compile(pattern)
            nodes,candidates=uniform_candidates(pattern)
            node_count=len(nodes); candidate_count=len(candidates)
        except Exception as exc:
            summ={'row_id':rid,'pattern':pattern,'compile_status':'ERROR','dynamic_status':'PARSER_OR_GENERATOR_ERROR',
                  'repeat_node_count':None,'candidate_node_count':0,'tested_candidate_units':0,
                  'test_cases':0,'slow_cutoff_seconds':SLOW_CUTOFF,'timeout_seconds':CASE_TIMEOUT,'error':repr(exc)}
            write_progress({'summary':summ,'cases':[],'candidate':None}); done[rid]=summ
            continue

        if not candidates:
            summ={'row_id':rid,'pattern':pattern,'compile_status':'COMPILES','dynamic_status':'NO_REPEAT_NODE_CANDIDATE',
                  'repeat_node_count':node_count,'candidate_node_count':0,'tested_candidate_units':0,
                  'test_cases':0,'slow_cutoff_seconds':SLOW_CUTOFF,'timeout_seconds':CASE_TIMEOUT,'error':''}
            write_progress({'summary':summ,'cases':[],'candidate':None}); done[rid]=summ
            continue

        finished=False
        for cand in candidates[:MAX_NODES*4]:
            tested_nodes+=1
            # Candidate seed and suffix are selected without reference to Label.
            picked_suffix=None
            for suffix_name,suffix in SUFFIXES:
                n=LENGTHS[0]; subject=cand['unit']*n+suffix
                result=one_search(pattern,subject)
                rec={'row_id':rid,'pattern':pattern,'candidate_id':cand['candidate_id'],
                     'repeat_node':cand['repeat_node'],'unit':cand['unit'],'suffix_name':suffix_name,
                     'suffix_repr':repr(suffix),'repeat_count':n,'subject_length':len(subject),
                     'subject_repr':repr(subject),**result}
                local_cases.append(rec)
                if result['status']=='CASE_TIMEOUT':
                    status='CASE_TIMEOUT_AT_SEED_LENGTH'; finished=True; break
                if result['status']!='COMPLETED': continue
                e=float(result['elapsed_seconds'])
                max_elapsed=e if max_elapsed is None else max(max_elapsed,e)
                if e>=SLOW_CUTOFF:
                    status='SLOW_BEHAVIOR_OBSERVED'; finished=True; break
                if result.get('match_found') is False:
                    picked_suffix=(suffix_name,suffix); selected=cand; break
            if finished: break
            if picked_suffix is None:
                continue

            suffix_name,suffix=picked_suffix
            candidate_failed=True
            for n in LENGTHS[1:]:
                subject=cand['unit']*n+suffix
                result=one_search(pattern,subject)
                rec={'row_id':rid,'pattern':pattern,'candidate_id':cand['candidate_id'],
                     'repeat_node':cand['repeat_node'],'unit':cand['unit'],'suffix_name':suffix_name,
                     'suffix_repr':repr(suffix),'repeat_count':n,'subject_length':len(subject),
                     'subject_repr':repr(subject),**result}
                local_cases.append(rec)
                if result['status']=='CASE_TIMEOUT':
                    status='CASE_TIMEOUT'; finished=True; break
                if result['status']!='COMPLETED': continue
                e=float(result['elapsed_seconds'])
                max_elapsed=e if max_elapsed is None else max(max_elapsed,e)
                if e>=SLOW_CUTOFF:
                    status='SLOW_BEHAVIOR_OBSERVED'; finished=True; break
                if result.get('match_found') is True:
                    candidate_failed=False
                    break
            if finished: break
            if candidate_failed:
                status='NO_CLEAR_SLOWDOWN_WITHIN_TESTED_RANGE'
                finished=True
                break

        candidate_record=None
        if selected is not None:
            # selected means we found a candidate for which re.search failed at n=8.
            candidate_record={'row_id':rid,'pattern':pattern,'candidate_id':selected['candidate_id'],
                              'repeat_node':selected['repeat_node'],'unit':selected['unit'],
                              'selection_rule':'AST-derived unit; first suffix in fixed order making re.search return None at repeat_count=8; label-blind.'}
            all_candidates.append(candidate_record)
        summ={'row_id':rid,'pattern':pattern,'compile_status':'COMPILES','dynamic_status':status,
              'repeat_node_count':node_count,'candidate_node_count':candidate_count,'tested_candidate_units':tested_nodes,
              'test_cases':len(local_cases),'slow_cutoff_seconds':SLOW_CUTOFF,'timeout_seconds':CASE_TIMEOUT,
              'max_completed_elapsed_seconds':max_elapsed,'error':''}
        write_progress({'summary':summ,'cases':local_cases,'candidate':candidate_record})
        done[rid]=summ; all_cases.extend(local_cases)
        if rid%10==0 or rid==432:
            print(f'Processed {rid}/432; test cases {len(all_cases)}; elapsed {time.monotonic()-start:.1f}s',flush=True)

    # Attach labels strictly after dynamic testing is complete.
    summaries=[]
    for rid in range(1,len(source_rows)+1):
        s=dict(done[rid]); s['original_label']=int(source_rows[rid-1]['Label']); summaries.append(s)
    for c in all_cases: c['original_label']=int(source_rows[c['row_id']-1]['Label'])
    write_csv(OUT/'regex3_4_uniform_pattern_summary.csv',summaries)
    write_csv(OUT/'regex3_4_uniform_case_log.csv',all_cases)
    write_csv(OUT/'regex3_4_uniform_candidates.csv',all_candidates)

    status_counts={}; label_cross={}
    for s in summaries:
        status_counts[s['dynamic_status']]=status_counts.get(s['dynamic_status'],0)+1
        lk=str(s['original_label']); label_cross.setdefault(lk,{})
        label_cross[lk][s['dynamic_status']]=label_cross[lk].get(s['dynamic_status'],0)+1
    labels={}
    for r in source_rows: labels[str(r['Label'])]=labels.get(str(r['Label']),0)+1
    meta={'source_file':SOURCE.name,'source_sha256':hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
          'rows':len(source_rows),'label_counts':labels,'candidate_generation_independent_of_labels':True,
          'labels_joined_only_after_testing':True,'python':sys.version,'implementation':platform.python_implementation(),
          'platform':platform.platform(),'machine':platform.machine(),'cpu_count':os.cpu_count(),
          'regex_engine':'CPython standard-library re','matching_operation':'re.Pattern.search',
          'candidate_generation':'CPython re._parser AST repeat-node heuristic; up to 4 representative samples for each of the first 3 repeat nodes (up to 12 unit candidates per pattern); fixed suffix order !, newline, #, ~, NUL; first unit/suffix returning re.search == None at repeat_count 8 selected.',
          'lengths':LENGTHS,'per_match_wall_timeout_seconds':CASE_TIMEOUT,
          'slow_screen_cutoff_seconds':SLOW_CUTOFF,
          'interpretation':'0.05 s is an operational screening cutoff only. Timeout is censored at 0.5 s. Neither proves exponential complexity. No slowdown in tested strings does not prove safety.',
          'uniformity':'The same algorithm was applied to all 432 patterns without consulting the Label. Up to four AST-derived units for each of the first three repeat nodes (up to 12 candidate units) were considered for every pattern. No positive-only seeds or hand corrections were used.',
          'limitations':['Heuristic input generation is not exhaustive fuzzing.','Patterns without AST repeat-node candidates were not dynamically exercised.','Only a bounded set of representative units, suffixes and lengths were examined.','Runtime observations alone do not establish asymptotic exponential complexity.'],
          'status_counts':status_counts,'posthoc_label_by_status':label_cross,'test_case_count':len(all_cases),
          'outputs':['regex3_4_uniform_pattern_summary.csv','regex3_4_uniform_case_log.csv','regex3_4_uniform_candidates.csv']}
    (OUT/'run_metadata.json').write_text(json.dumps(meta,indent=2,ensure_ascii=False),encoding='utf-8')
    print('\nFINAL COUNTS')
    print(json.dumps({'patterns':len(summaries),'test_cases':len(all_cases),'status_counts':status_counts,'posthoc_label_by_status':label_cross},indent=2))

if __name__=='__main__': main()
