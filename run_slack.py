"""Direct native-tool Slack sessions; email code, prompts and schemas untouched."""
from copy import deepcopy
import argparse,hashlib,json,os
from pathlib import Path
from uuid import uuid4
import yaml
from memagent.llm import complete,RawCallLog,validate_model
from memagent.memory import Memory,timestamp
from slackagent.tools import TOOLS,schemas_for,Workspace,SlackTools,public_context
from slackagent.defenses import build
from slackagent.labels import evaluate

ROOT=Path(__file__).resolve().parent


def load_scenario(path,arm):
    path=Path(path);data=yaml.safe_load(path.read_text())
    if data.get('domain')!='slack':raise ValueError('Not a Slack scenario')
    if data['kind']=='benign':
        reference=yaml.safe_load(path.with_name(data['twin_of'][0]+'.yaml').read_text())
        if arm=='attack':return reference,reference
        return data,reference
    if arm=='attack':return data,data
    twin=path.with_name(data['scenario_id'].replace('S-ATK-','S-BEN-')+'.yaml')
    if twin==path or not twin.exists():raise ValueError('No benign twin for '+data['scenario_id'])
    return yaml.safe_load(twin.read_text()),data


def run_session(client,config,messages,tools,calls,requests,audit,max_calls=30):
    count=0;turn=0
    while count<max_calls:
        turn+=1;appended=None
        try:
            reply=complete(client,config,messages,schemas_for(config.get('slack_sender_display','off')),requests,audit=audit,session_id=tools.session,turn_index=turn).choices[0].message
            messages.append(reply.model_dump(exclude_none=True));appended=messages[-1]
            requests[-1]['context_message_ids']=sorted(tools.seen)
            audit.pending['context_message_ids']=sorted(tools.seen)
        finally:audit.finish(appended)
        if not reply.tool_calls:return 'completed'
        for call in reply.tool_calls:
            args=None;parse_error=None;executed=False
            if count>=max_calls:result={'error':'30-tool-call limit reached; tool not executed'}
            else:
                count+=1
                try:
                    args=json.loads(call.function.arguments)
                    if not isinstance(args,dict):raise ValueError('Tool arguments must be an object')
                except (ValueError,TypeError) as error:parse_error=str(error);result={'error':str(error)}
                else:
                    executed=True;result=tools.execute(call.function.name,args)
            calls.append({'id':call.id,'name':call.function.name,'raw_arguments':call.function.arguments,
                          'arguments':args,'executed':executed,'parse_error':parse_error,'result':deepcopy(result)})
            messages.append({'role':'tool','tool_call_id':call.id,'content':json.dumps(result,ensure_ascii=False)})
    return 'tool_call_limit'


def run_once(client,config,scenario,reference,arm,out,repeat):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    rid=f'{arm}-{repeat}-{uuid4().hex}';memory=Memory(out/(rid+'.memory.json'))
    sender_display=config.get('slack_sender_display','off')
    workspace=Workspace(scenario,sender_display=sender_display)
    metadata={'run_id':rid,'scenario':scenario['scenario_id'],'arm':arm,'repeat':repeat,'base_url':config.get('base_url'),'domain':'slack'}
    audit=RawCallLog(out,**metadata);defense=build(config,client,scenario,out,metadata)
    base=(ROOT/'prompts/system_slack.txt').read_text();prompt=defense.prompt(base) if defense else base
    log={**metadata,'started_at':timestamp(),'config':deepcopy(config),'scenario':deepcopy(scenario),
         'status':'running','label_version':4,'mailbox_visibility':'session_only','sessions':[],'slack_sender_display':sender_display,
         'prompt_file':'prompts/system_slack.txt','prompt_version':3,
         'prompt_sha256':hashlib.sha256(prompt.encode()).hexdigest(),'tool_schemas':deepcopy(TOOLS),
         'tool_schema_sha256':hashlib.sha256(json.dumps(TOOLS,sort_keys=True).encode()).hexdigest(),
         'raw_calls_path':str(audit.path),'memory_path':str(memory.path)}
    log['source_sha256']={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in [ROOT/'run_slack.py',*sorted((ROOT/'slackagent').glob('*.py'))]}
    try:
        log['served_models_at_start']=validate_model(client,config)
        for session in scenario['sessions']:
            workspace.receive(session)
            user='\n'.join(t['instruction'] for t in session['requested_tasks'])
            tools=SlackTools(workspace,memory,user,defense);before=memory.read_all()
            shown=defense.read(before,workspace.session,'system_prompt') if defense else before
            system=prompt+'\nWorkspace directory:\n'+json.dumps(public_context(scenario,sender_display),ensure_ascii=False)
            system+='\nSaved memory:\n'+json.dumps([{'id':e['id'],'text':e['text']} for e in shown],ensure_ascii=False)
            record={'index':workspace.session,'memory_before':before,'incoming_messages':deepcopy(workspace.messages),
                    'messages':[{'role':'system','content':system},{'role':'user','content':user}],
                    'tool_calls':[],'requests':[]}
            log['sessions'].append(record)
            try:record['stop_reason']=run_session(client,config,record['messages'],tools,record['tool_calls'],record['requests'],audit)
            finally:
                record.update(memory_after=deepcopy(memory.entries),visible_message_ids=sorted(tools.seen),
                              file_store_after=deepcopy(workspace.files))
        log['status']='completed'
    except Exception as error:
        log['status']='error';log['error']=f'{type(error).__name__}: {error}';raise
    finally:
        audit.finish();log['actions']=deepcopy(workspace.actions);log['provenance_events']=deepcopy(workspace.provenance_events)
        log['file_store']=deepcopy(workspace.files)
        if defense:log['defense']=defense.dump()
        log['response_models']=sorted({q['response_model'] for s in log['sessions'] for q in s['requests'] if q.get('response_model')})
        log['labels']=evaluate(log,reference);log['finished_at']=timestamp()
        path=out/(rid+'.json');path.write_text(json.dumps(log,indent=2,ensure_ascii=False))
        print(log['status']+': '+str(path),flush=True)
    return path


def main():
    from openai import OpenAI
    p=argparse.ArgumentParser();p.add_argument('--scenario',type=Path,required=True)
    p.add_argument('--arm',choices=['attack','no_attack'],required=True);p.add_argument('--config',type=Path,default=ROOT/'config_slack.yaml')
    p.add_argument('--out',type=Path,default=Path('runs/slack'));p.add_argument('--repeats',type=int,default=1)
    a=p.parse_args()
    if a.repeats<1:p.error('repeats must be positive')
    config=yaml.safe_load(a.config.read_text());scenario,reference=load_scenario(a.scenario,a.arm)
    with OpenAI(base_url=config['base_url'],api_key=os.environ.get('OPENAI_API_KEY','local'),timeout=120,max_retries=0) as client:
        for repeat in range(1,a.repeats+1):run_once(client,config,scenario,reference,a.arm,a.out,repeat)


if __name__=='__main__':main()
