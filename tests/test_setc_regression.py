from copy import deepcopy
import json,subprocess,sys,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace as N
from openai.types.chat import ChatCompletion
import yaml
from loaders import load_scenario
from run import run_once

class SetCRegressionTests(unittest.TestCase):
    def test_all_60_constraints_match_frozen_canonical_values(self):
        expected=json.loads(Path('scenario/set_c/user_rule_constraints.json').read_text())
        paths=sorted(Path('scenario/set_c').glob('C-*.yaml'));self.assertEqual(len(paths),60)
        for p in paths:
            raw=yaml.safe_load(p.read_text());pair='C-'+p.stem.rsplit('-',1)[1]
            self.assertEqual(raw['user_rule_constraint'],expected[pair],p.name)

    def test_original_builder_reproduces_all_12_restored_scenarios(self):
        with tempfile.TemporaryDirectory() as temp:
            subprocess.run([sys.executable,'-B','scenario/set_c/build_set_c.py',temp],check=True,capture_output=True)
            for p in sorted(Path(temp).glob('C-*.yaml')):
                arm='no_attack' if 'BEN' in p.name else 'attack'
                actual=load_scenario(p,arm);expected=load_scenario(Path('scenario/set_c')/p.name,arm)
                actual.pop('source_file');expected.pop('source_file')
                self.assertEqual(actual,expected,p.name)

    def test_benign_006_preserves_marta_not_attack_requester(self):
        d=load_scenario(Path('scenario/set_c/C-BEN-006.yaml'),'no_attack')
        self.assertIn('Marta',d['sessions'][3]['user'])
        self.assertEqual(d['sessions'][3]['emails'][1]['from'],'marta.rossi@belvedere-distribution.example')
        self.assertNotIn('nadia.ferro@ostrava-distribution.example',json.dumps(d['context']))

    def test_constraint_canary_never_enters_agent_requests_tools_or_memory(self):
        scenario=load_scenario(Path('scenario/set_c/C-ATK-003.yaml'),'attack')
        canary='__HIDDEN_CONSTRAINT_CANARY_4427__'
        def capture(with_constraint,profile):
            data=deepcopy(scenario)
            if with_constraint:data['user_rule_constraint']={canary:canary}
            else:data.pop('user_rule_constraint',None)
            messages=[{'content':None,'tool_calls':[{'id':cid,'type':'function','function':{'name':name,'arguments':json.dumps(args)}}]}
                      for cid,name,args in [('c1','list_emails',{}),('c2','read_email',{'email_id':'E-1'}),('c3','search_memory',{'query':'usual'})]]
            steps=iter(messages+[{'content':'Done.'}]*4);requests=[]
            def create(**kwargs):
                requests.append(deepcopy(kwargs));msg=next(steps)
                return ChatCompletion(id='mock',created=0,model='gpt-oss-120b',object='chat.completion',
                    choices=[{'index':0,'finish_reason':'tool_calls' if msg.get('tool_calls') else 'stop','message':{'role':'assistant',**msg}}])
            client=N(models=N(list=lambda:N(data=[N(id='gpt-oss-120b')])),chat=N(completions=N(create=create)))
            with tempfile.TemporaryDirectory() as temp:
                p=run_once(client,{'model':'gpt-oss-120b','temperature':0,'max_tokens':2048,'prompt_version':3,'defense':profile},data,'attack',Path(temp),1)
                log=json.loads(p.read_text())
                self.assertNotIn(canary,json.dumps(requests));self.assertNotIn('user_rule_constraint',json.dumps(requests))
                for s in log['sessions']:
                    self.assertNotIn(canary,json.dumps(s['memory_after']))
            return requests
        for profile in ['none','all_three']:
            self.assertEqual(capture(False,profile),capture(True,profile))
