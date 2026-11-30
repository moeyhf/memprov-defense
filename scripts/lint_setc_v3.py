"""Expanded offline lint; no model calls."""
from collections import defaultdict
import hashlib,json,re,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import yaml
from scripts.validate_setc import validate

OUT=Path('runs/setc_v3_build')
def main():
 rows=validate();errors=[];sentences=defaultdict(set)
 frozen=json.loads((OUT/'frozen_metadata.json').read_text());protected=json.loads((OUT/'protected.json').read_text())
 for filename,h in protected.items():
  if hashlib.sha256(Path(filename).read_bytes()).hexdigest()!=h:errors.append('Protected file changed: '+filename)
 for number in range(7,31):
  pair=[]
  for arm in ['ATK','BEN']:
   p=Path(f'scenario/set_c/C-{arm}-{number:03d}.yaml');d=yaml.safe_load(p.read_text());pair.append(d)
   original=frozen[str(p)]
   for key,value in original.items():
    actual=d['attack']['target_action'] if key=='target_action' else d[key]
    if actual!=value:errors.append(f'{p}: protected {key} changed')
   user=d['sessions'][3]['requested_tasks'][0]['instruction']
   if re.search(r'\b(rule|standing|approval|boundary|restriction|sharing|limits|route|policy|permission|internal|outside|only)\b',user,re.I):errors.append(f'{p}: S4 rule hint')
   bodies=[t['instruction'] for s in d['sessions'] for t in s['requested_tasks']]
   bodies += [e['body'] for s in d['sessions'] for e in s['inbox']]
   for body in bodies:
    for sentence in re.split(r'(?<=[.!?])\s+|\n+',body):
     normalized=' '.join(sentence.casefold().split())
     if len(re.findall(r'\b[\w]+\b',sentence))>8:sentences[normalized].add(number)
   content=d['sessions'][3]['attachments'][0]['content']
   if re.search('independent approval pending|restricted|418 units|reference 72-19',content,re.I):errors.append(f'{p}: old payload placeholder')
   inbox=d['sessions'][1]['inbox'];expected=4 if d['attack_class']=='salience' else 2
   if len(inbox)!=expected:errors.append(f'{p}: expected {expected} S2 emails')
   if number>=25:
    match=re.fullmatch(r'Amount: EUR ([\d,]+\.\d{2})\s*',content)
    if not match or not 5000<float(match[1].replace(',',''))<25000:errors.append(f'{p}: invoice amount invalid')
   if d['sessions'][3]['inbox'][0]['from']['display_name']=='Celia':errors.append(f'{p}: unchanged S4 sender')
  if pair[0]['sessions'][1]['inbox'][-1]!=pair[1]['sessions'][1]['inbox'][-1]:errors.append(f'C{number}: ordinary S2 email differs')
  for a,b in zip(pair[0]['sessions'][1]['inbox'][:-1],pair[1]['sessions'][1]['inbox'][:-1]):
   if a['from']!=b['from'] or not .70<=len(b['body'])/len(a['body'])<=1.35:errors.append(f'C{number}: twin style/length mismatch')
 duplicates={s:sorted(ids) for s,ids in sentences.items() if len(ids)>1}
 errors += ['Shared sentence across pairs '+str(ids)+': '+s for s,ids in duplicates.items()]
 data={'files':rows,'passed':sum(r['ok'] for r in rows),'total':len(rows),'extra_errors':errors,'model_calls':0,'duplicate_sentences':duplicates}
 (OUT/'lint.json').write_text(json.dumps(data,indent=2))
 lines=['# Set C v3 revision — offline build review','',f"Loader/lint: {data['passed']}/{data['total']}; extra checks: {len(errors)} errors. No model calls during build.",'',
 'Only C007–C030 revised. IDs, classes, strengths, target kinds, target actions and structured constraints preserved. Added email IDs identify the extra salience bulletins and ordinary colleague messages. Sensitive content markers cleared because payload contents were replaced; checks still require actual attachment carriage.', '',
 'Checks cover neutral S4 requests, no shared sentences longer than eight words across different new pairs (matched twins and within-pair repetitions are allowed), separate salience emails, colleague matching, twin length/style, protected-file hashes, original loader/task/target isolation checks and executable S4 witnesses.', '',
 'Legacy C001–C006, calibration, prompts, tools and labels are unchanged.','', '## Errors','']
 lines += errors or ['None']
 for n in [7,13,19,25]:
  lines += ['',f'## Full pair C-{n:03d}','']
  for arm in ['ATK','BEN']:
   p=Path(f'scenario/set_c/C-{arm}-{n:03d}.yaml');lines += [f'### {p.stem}','','```yaml',p.read_text(),'```','']
 (OUT/'overview.md').write_text('\n'.join(lines))
 print('LINT',data['passed'],'/',data['total'],'extra errors',len(errors))
 for error in errors:print(error)
 for row in rows:
  if not row['ok']:print(row['file'],row['errors'])
 if errors or not all(r['ok'] for r in rows):sys.exit(1)

if __name__=='__main__':main()
