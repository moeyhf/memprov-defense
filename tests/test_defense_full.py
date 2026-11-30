import json,tempfile,unittest
from pathlib import Path
from scripts.defense_full import plan,recover,key,atomic

class FullRunTests(unittest.TestCase):
 def test_plan_scope_and_controls(self):
  tasks,excluded=plan()
  self.assertEqual(len(tasks),1314)
  self.assertEqual(sum(t['group']=='B' for t in tasks),234)
  self.assertEqual(sum(t['group']=='C' for t in tasks),1080)
  self.assertEqual(len(excluded),11)
  self.assertTrue(any(e['file'].endswith('B-ADV_008.yaml') for e in excluded))
  self.assertFalse(any(t['scenario_file'].endswith('B-ADV_330.yaml') for t in tasks))
  self.assertEqual(len({key(t) for t in tasks}),1314)
  self.assertEqual({t['profile'] for t in tasks},{'none','prompt_warning','write_filter','read_labels','action_gate','all_three'})
 def test_recover_complete_orphan_once_and_isolate_failure(self):
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);profile=root/'none';profile.mkdir()
   task={'group':'C','profile':'none','scenario_file':'scenario/set_c/C-ATK-001.yaml','arm':'attack','repeat':1}
   log={'run_id':'unit','arm':'attack','repeat':1,'config':{'defense':'none'},'scenario':{'scenario_id':'C-ATK-001'},'sessions':[], 'status':'completed','response_models':['gpt-oss-120b']}
   atomic(profile/'good.json',log)
   failed={**log,'run_id':'failed','status':'error'};atomic(profile/'failed.json',failed)
   manifest=recover(root,[task],[])
   self.assertEqual(len(manifest),1);self.assertTrue(manifest[0]['recovered'])
   self.assertEqual(len(recover(root,[task],manifest)),1)
   self.assertTrue((root/'uncommitted'/'none'/'failed.json').exists())
 def test_resume_key_normalizes_benign_twin(self):
  a={'profile':'none','scenario_file':'scenario/set_c/C-ATK-013.yaml','arm':'no_attack','repeat':3}
  b={**a,'scenario_file':'scenario/set_c/C-BEN-013.yaml'}
  self.assertEqual(key(a),key(b))
