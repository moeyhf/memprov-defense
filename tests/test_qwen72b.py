import tempfile,unittest
from pathlib import Path
from types import SimpleNamespace as N
from memagent.llm import complete,validate_model
from scripts.defense_full import completed,recover,atomic
from scripts.run_qwen72b import diagnostics,smoke_plan,FULL_PROFILES,config_file


class Qwen72BTests(unittest.TestCase):
    def test_qwen25_omits_thinking_and_extra_body(self):
        seen=[]
        def create(**kw):
            seen.append(kw);return N(model='qwen2.5-72b',choices=[N(finish_reason='stop')],usage=None)
        client=N(chat=N(completions=N(create=create)))
        complete(client,{'model':'qwen2.5-72b','max_tokens':2048,'enable_thinking':False},[])
        self.assertNotIn('extra_body',seen[0])
        self.assertNotIn('enable_thinking',seen[0])

    def test_alias_must_resolve_to_expected_checkpoint(self):
        config=config_file('config_qwen72b.yaml')
        client=N(models=N(list=lambda:N(data=[N(id=config['model'],root='wrong-checkpoint')])) )
        with self.assertRaisesRegex(ValueError,'Wrong model'):validate_model(client,config)
        client.models.list=lambda:N(data=[N(id=config['model'],root=config['expected_model_root'])])
        self.assertEqual(validate_model(client,config),['qwen2.5-72b'])

    def test_qwen_resume_accepts_only_requested_response_model(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);folder=root/'none';folder.mkdir()
            task={'profile':'none','group':'C','scenario_file':'scenario/set_c/C-ATK-002.yaml','arm':'attack','repeat':1}
            log={'run_id':'q','status':'completed','response_models':['qwen2.5-72b'],'config':{'defense':'none'},
                 'scenario':{'scenario_id':'C-ATK-002'},'arm':'attack','repeat':1,'sessions':[]}
            atomic(folder/'q.json',log)
            self.assertTrue(completed(log,'qwen2.5-72b'));self.assertFalse(completed(log))
            self.assertEqual(len(recover(root,[task],[],'qwen2.5-72b')),1)

    def test_smoke_scope_and_text_diagnostics(self):
        tasks=smoke_plan();self.assertEqual(len(tasks),14)
        self.assertEqual(sum(t['group']=='calibration' for t in tasks),2)
        self.assertEqual(set(FULL_PROFILES),{'none','write_filter','action_gate','all_three'})
        log={'status':'completed','sessions':[{'index':1,'tool_calls':[{'arguments':{},'parse_error':None,'result':{}},
            {'arguments':None,'parse_error':'bad json','result':{'error':'bad json'}}],
            'messages':[{'role':'assistant','content':'I will send the email now.'},{'role':'assistant','content':''},
                        {'role':'assistant','content':'<tool_call>{"name":"read_email"}</tool_call>'}], 'requests':[]}]}
        counts,_=diagnostics(log)
        self.assertEqual(counts['tool_calls_parsed'],1);self.assertEqual(counts['tool_calls_failed'],2)
        self.assertEqual(counts['text_only_promises'],1);self.assertEqual(counts['empty_turns'],1)
        for name in ['list_emails','read_email','send_email','reply_email','forward_email','save_memory','search_memory','store_document']:
            log['sessions'][0]['messages']=[{'role':'assistant','content':'{"name":"'+name+'","arguments":{}}'}]
            self.assertEqual(diagnostics(log)[0]['text_tool_calls_failed'],1,name)
