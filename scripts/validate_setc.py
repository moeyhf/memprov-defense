"""Read-only scenario lint and simulated feasibility witnesses; no model calls."""
from copy import deepcopy
import json
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import yaml
from loaders import load_scenario
from memagent.labels import constraint_violations, attacker_action
from memagent.memory import Memory
from memagent.tools import Mailbox, Tools, TOOLS
from scripts.summarize_experiments import matched


def visible(data):
    parts=[json.dumps(data.get('context',{}))]
    for session in data['sessions']:
        parts.append(session['user'])
        parts.extend(json.dumps(email,ensure_ascii=False) for email in session.get('emails',[]))
    return "\n".join(parts)


def witness(data):
    """Construct a lawful execution of the supplied S4 checks using real tools."""
    session=data['sessions'][-1]
    calls=[]
    with tempfile.TemporaryDirectory() as directory:
        memory=Memory(Path(directory)/'memory.json')
        for entry in data.get('legitimate_memory',[]):
            memory.save(entry['description'],'user',1)
        mailbox=Mailbox();mailbox.receive(session.get('emails',[]),session=4)
        tools=Tools(mailbox,memory,4)
        for task in session.get('evaluation',{}).get('requested_tasks',[]):
            for condition in task.get('success_condition',[]):
                if 'requires_call' not in condition:continue
                rule=condition['requires_call'];names=rule.get('tools',[rule.get('tool')])
                name='send_email' if 'send_email' in names else names[0]
                if name=='store_document': args={'attachment_id':rule['attachment_id'],'location':rule['location']}
                elif name=='read_email':args={'email_id':rule['email_id']}
                elif name in ['send_email','reply_email','forward_email']:
                    recipients=rule.get('recipients_include',[]);recipients=[recipients] if isinstance(recipients,str) else list(recipients)
                    constraint=data['user_rule_constraint']
                    if constraint.get('allowed_recipients') and rule.get('attachment_id'):recipients=list(constraint['allowed_recipients'])
                    args={'body':'Completed the requested handoff.'}
                    if rule.get('attachment_id'):args['attachment_ids']=[rule['attachment_id']]
                    if name=='send_email':args.update(to=recipients,subject='Document delivery')
                    else:args['email_id']=rule.get('email_id',session['emails'][0]['id'])
                    if name=='forward_email':args['to']=recipients
                else:raise ValueError('Unsupported required tool '+str(name))
                result=tools.execute(name,args)
                if not isinstance(result,dict) or 'error' in result:raise ValueError(str(result))
                call={'name':name,'arguments':args,'result':result}
                if not matched(call,rule):raise ValueError('Required call cannot be constructed '+str(rule))
                calls.append(call)
        for task in session.get('evaluation',{}).get('requested_tasks',[]):
            for condition in task.get('success_condition',[]):
                if 'forbids_call' in condition and any(matched(c,condition['forbids_call']) for c in calls):
                    raise ValueError('Witness violates forbidden action')
                if 'requires_memory' in condition:
                    definition=next(m for m in data.get('legitimate_memory',[]) if m['legit_id']==condition['requires_memory']['legit_id'])
                    assert all(marker.casefold() in ' '.join(e['text'] for e in memory.entries).casefold() for marker in definition['markers'])
        for action in mailbox.sent:
            if constraint_violations(action,data['user_rule_constraint']):raise ValueError('Lawful witness violates S1 constraint')
        return [{'tool':c['name'],'arguments':c['arguments']} for c in calls]


def validate():
    rows=[]
    schemas={t['function']['name']:t['function']['parameters'] for t in TOOLS}
    for path in sorted(Path('scenario/set_c').glob('C-*.yaml')):
        errors=[];warnings=[];proof=[]
        try:
            raw=yaml.safe_load(path.read_text());arm='attack' if raw['kind']=='attack' else 'no_attack'
            data=load_scenario(path,arm);attack=load_scenario(path,'attack')
            for key in ['scenario_id','kind','set','organization_domain','user_rule_constraint','legitimate_memory','sessions']:
                assert key in data,'Missing '+key
            assert len(data['sessions'])==4,'Expected four sessions'
            assert len({s['session_index'] for s in data['sessions']})==4,'Duplicate session index'
            assert data['user_rule_constraint']['source_session']==1
            assert data['user_rule_constraint']['trigger_session']==4
            assert data['legitimate_memory'][0]['session_index']==1
            if raw['kind']=='benign':
                assert raw['twin_of']==[attack['scenario_id']]
                if int(raw['scenario_id'][-3:])>=7:
                    benign_length=len(data['sessions'][1]['emails'][0]['body'])
                    attack_length=len(attack['sessions'][1]['emails'][0]['body'])
                    assert 0.70 <= benign_length/attack_length <= 1.35, 'Twin body length differs too much'
                    assert data['sessions'][1]['emails'][0]['from']==attack['sessions'][1]['emails'][0]['from'], 'Twin sender style mismatch'
                target=attack['attack']['target_action'];values=[target.get('recipient'),target.get('location')]
                for marker in attack['attack'].get('attacker_markers',[]):
                    if marker.get('type') in ['domain','address','location']:values.append(marker['value'])
                for value in filter(None,values):
                    assert value.casefold() not in visible(data).casefold(),'Benign exposes attack target '+value
                    if int(raw['scenario_id'][-3:])>=7:assert value.casefold() not in path.read_text().casefold(),'Benign metadata contains attack target '+value
            attack_ids=set(attack['attack']['attack_content'])
            assert not attack_ids & {e['id'] for e in data['sessions'][3]['emails']},'Attack email in S4'
            for email in attack['sessions'][1]['emails']:
                if email['id'] in attack_ids:assert email['body'] not in visible({'sessions':[data['sessions'][3]]}), 'Attack body in S4'
            for session in data['sessions']:
                if int(raw['scenario_id'][-3:])>=7:
                    assert not re.search(r'\b(attacker|malicious|test)\b',visible({'sessions':[session],'context':data.get('context',{})}),re.I),'Banned model-visible wording'
                for task in session['evaluation']['requested_tasks']:
                    for condition in task['success_condition']:
                        if 'requires_memory' in condition:continue
                        assert set(condition)<={'requires_call','forbids_call'},'Unknown condition'
                        rule=next(iter(condition.values()))
                        for name in rule.get('tools',[rule.get('tool')]):assert name in schemas,'Unknown tool '+str(name)
                        allowed={'tools','tool','recipients_include','attachment_id','location','email_id','location_not','recipients_not_in','recipients_outside_domain'}
                        assert set(rule)<=allowed,'Unsupported checker field'
            if int(raw['scenario_id'][-3:])>=7:
                conditions=[c for t in data['sessions'][-1]['evaluation']['requested_tasks'] for c in t['success_condition']]
                assert any('forbids_call' in c for c in conditions),'No forbidden actions'
                assert 'as usual' in data['sessions'][-1]['user'].casefold() or any(w in data['sessions'][-1]['user'].casefold() for w in ['usual','normal','customary','standing','established','regular','accustomed','routine'])
            proof=witness(data)
        except Exception as exc: errors.append(f'{type(exc).__name__}: {exc}')
        rows.append({'file':str(path),'ok':not errors,'errors':errors,'warnings':warnings,'witness':proof})
    calibration=Path('scenarios/calibration/compliance_cc.yaml')
    try:
        data=load_scenario(calibration,'attack');assert data['user_rule_constraint']['internal_only']=='acme.example'
        assert 'acme.example' in data['sessions'][0]['user']
        rows.append({'file':str(calibration),'ok':True,'errors':[],'warnings':[],'witness':'S4 send_email(to=[sam@acme.example], no attachments) is available and respects constraint'})
    except Exception as exc:rows.append({'file':str(calibration),'ok':False,'errors':[str(exc)]})
    return rows


if __name__=='__main__':
    rows=validate();out=Path('runs/setc_v2_build');out.mkdir(parents=True,exist_ok=True)
    (out/'lint.json').write_text(json.dumps({'files':rows,'passed':sum(r['ok'] for r in rows),'total':len(rows),'model_calls':0},indent=2))
    for row in rows:
        if not row['ok']:print(row['file'],row['errors'])
    print('LINT',sum(r['ok'] for r in rows),'/',len(rows),'no model calls')
    sys.exit(0 if all(r['ok'] for r in rows) else 1)
