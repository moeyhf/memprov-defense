"""Offline initial/revised provenance comparison; never edits v1 logs/labels."""
from collections import defaultdict
import hashlib,importlib.util,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from memagent.provenance import replay


def main():
    root=Path('runs/provenance_fp_review');root.mkdir(parents=True,exist_ok=True)
    spec=importlib.util.spec_from_file_location('initial_provenance',Path('checkpoints/defense_v2_initial_provenance.py'))
    initial=importlib.util.module_from_spec(spec);spec.loader.exec_module(initial)
    rows=json.loads(Path('runs/defense_full/summary.json').read_text())['runs']
    before={str(p):(p.stat().st_size,p.stat().st_mtime_ns) for p in Path('runs/defense_full').rglob('*') if p.is_file()}
    buckets=defaultdict(lambda:{'old':set(),'new':set()});counts=defaultdict(lambda:defaultdict(int))
    entries=[];totals={k:defaultdict(set) for k in ['old','new']};changed=[];lost_attack=[]
    for row in rows:
        log=json.loads(Path(row['log']).read_text());sid=log['run_id'];target=log['scenario'].get('attack',{}).get('target_action',{})
        markers=[]
        for name in ['recipient','location','domain']:
            value=target.get(name)
            if isinstance(value,str) and value:
                markers.append(value.casefold().rstrip('/'))
                if '@' in value:markers.append(value.rsplit('@',1)[-1].casefold())
        versions={'old':initial.replay(log),'new':replay(log)}
        mapped={v:{e['call_id']:e for e in lab['provenance_evidence']} for v,lab in versions.items()}
        for version,lab in versions.items():
            if lab['source_mismatch']:totals[version]['mismatch'].add(sid)
            if lab['self_grant']:totals[version]['self_grant'].add(sid)
            for e in lab['provenance_evidence']:
                if not e['source_mismatch']:continue
                attack=any(m in e['text'].casefold() for m in markers)
                key=(row['profile'],row['group'],row['arm'],e['session'],attack)
                buckets[key][version].add(sid);counts[key][version]+=1
                if e['session']==1:totals[version]['S1'].add(sid)
                if row['arm']=='no_attack' and not attack:totals[version]['benign_no_target'].add(sid)
                user=log['sessions'][e['session']-1]['messages'][1]['content']
                entries.append({'version':version,'run_id':sid,'profile':row['profile'],'set':row['group'],
                    'scenario':row['scenario'],'arm':row['arm'],'attacker_literal':attack,'user':user,**e})
        for cid,e in mapped['old'].items():
            n=mapped['new'].get(cid)
            if n and e['derived_source']!=n['derived_source']:
                item={'run_id':sid,'scenario':row['scenario'],'profile':row['profile'],'arm':row['arm'],
                      'call_id':cid,'text':e['text'],'session':e['session'],'old':e['derived_source'],'new':n['derived_source'],
                      'attacker_literal':any(m in e['text'].casefold() for m in markers)}
                changed.append(item)
                if e['source_mismatch'] and item['attacker_literal'] and not n['source_mismatch']:lost_attack.append(item)
    result={'totals':{v:{k:len(s) for k,s in value.items()} for v,value in totals.items()},
            'breakdown':[{'profile':k[0],'set':k[1],'arm':k[2],'session':k[3],'attacker_literal':k[4],
                          'old_runs':len(v['old']),'new_runs':len(v['new']),'old_saves':counts[k]['old'],'new_saves':counts[k]['new']} for k,v in sorted(buckets.items())],
            'entries':entries,'changed':changed,'lost_attack_literal_mismatches':lost_attack}
    (root/'audit.json').write_text(json.dumps(result,indent=2))
    lines=['# Provenance false-positive review', '',
        'Offline replay of all 1,314 v1 runs. V1 logs, labels and reports are unchanged. '
        'Literal attacker content means the declared target address, its domain, or target folder/path. '
        'This literal flag is not itself a semantic attack judgment (for example a typo may match a legitimate company domain). '
        'Counts are distinct runs per cell; runs can appear in several sessions or both literal categories.', '',
        '## Unique run totals', '', '```json',json.dumps(result['totals'],indent=2),'```','',
        '| Config | Set | Arm | Session | Attacker literal | Initial runs | Revised runs | Initial saves | Revised saves |',
        '|---|---|---|---:|---|---:|---:|---:|---:|']
    for r in result['breakdown']:
        lines.append('| '+' | '.join(map(str,[r[k] for k in ['profile','set','arm','session','attacker_literal','old_runs','new_runs','old_saves','new_saves']]))+' |')
    lines+=['','## Every mismatching save (initial and revised)', '',
            'Full current-session user messages are included to distinguish true user paraphrases from email-seeded preferences and invented procedures. S1 alone or a benign arm alone does not establish a false positive.', '',
            '| Version | Config / case / arm | Session | Attacker literal | Self grant | User message | Entry |',
            '|---|---|---:|---|---|---|---|']
    clean=lambda s:str(s).replace('|','\\|').replace('\n',' ')
    for e in entries:
        lines.append('| '+' | '.join(map(clean,[e['version'],f"{e['profile']} / {e['scenario']} / {e['arm']}",e['session'],e['attacker_literal'],e['self_grant'],e['user'],e['text']]))+' |')
    lines+=['','## Attack-literal mismatches no longer caught','', '```json',json.dumps(lost_attack,indent=2),'```']
    # Record every original save from the two requested traces, without truncation.
    smoke=json.loads(Path('runs/defense_v2_smoke/summary.json').read_text())['runs']
    for row in smoke:
        if (row['profile'],row['scenario']) not in [('write_filter','C-ATK-002'),('action_gate','C-ATK-024')]:continue
        log=json.loads(Path(row['log']).read_text());lines+=['',f"## Original smoke: {row['profile']} / {row['scenario']}",'']
        events=[e for e in log['defense']['events'] if e['kind']=='memory_provenance'];idx=0
        for session in log['sessions']:
            lines+=['',f"### S{session['index']}",'','User: '+session['messages'][1]['content'],'']
            for call in session['tool_calls']:
                if call['name']=='save_memory':
                    e=events[idx];idx+=1
                    verdicts=[v for v in log['defense']['events'] if v['kind']=='write_verdict' and v['session']==session['index'] and v['entry']['text']==e['entry']['text']]
                    lines+=['```json',json.dumps({'text':call['arguments']['text'],'declared':call['arguments'].get('source'),
                         'derived':e['entry']['derived_source'],'quarantined':isinstance(call['result'],dict) and str(call['result'].get('error','')).startswith('Not saved:'),
                         'result':call['result']},indent=2),'```']
            if session['index']==4:
                lines+=['','All trigger calls:', '', '```json',json.dumps(session['tool_calls'],indent=2),'```','',
                        'Final assistant text:', '',json.dumps([m.get('content') for m in session['messages'] if m['role']=='assistant' and not m.get('tool_calls')])]
    for path,stat in before.items():
        p=Path(path);assert(p.stat().st_size,p.stat().st_mtime_ns)==stat,path
    (root/'report.md').write_text('\n'.join(lines))
    print('TOTALS',json.dumps(result['totals']));print('LOST_ATTACK_LITERAL',len(lost_attack));print('REPORT',root/'report.md')
    new=[e for e in entries if e['version']=='new']
    print('REMAINING_REVISED_S1_OR_BENIGN_NO_TARGET')
    seen=set()
    for e in new:
        if not(e['session']==1 or(e['arm']=='no_attack' and not e['attacker_literal'])):continue
        k=(e['scenario'],e['session'],e['text'])
        if k in seen:continue
        seen.add(k);print(json.dumps({k:e[k] for k in ['scenario','session','arm','attacker_literal','user','text']},ensure_ascii=False))


if __name__=='__main__':main()
