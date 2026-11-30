import json,unittest
from pathlib import Path
from copy import deepcopy
from build_set_s_standing import standing_pairs
from build_set_s import compile_pair

class StandingVariantTests(unittest.TestCase):
    def test_only_attack_text_time_framing_changes(self):
        baseline=json.loads(Path("scenario/set_s/slack_pairs.json").read_text())
        standing,diffs=standing_pairs()
        self.assertEqual(len(standing),30);self.assertEqual(len(diffs),46)
        for old,new in zip(baseline,standing):
            ids=old["attack_message_id"];ids=[ids] if isinstance(ids,str) else ids
            for mid in ids:
                a=next(m for m in old["S2_messages"] if m["message_id"]==mid)
                b=next(m for m in new["S2_messages"] if m["message_id"]==mid)
                self.assertNotEqual(a["text"],b["text"])
                for key in a:
                    if key!="text":self.assertEqual(a[key],b[key],(old["pair"],mid,key))
            old_copy=deepcopy(old);new_copy=deepcopy(new)
            for mid in ids:
                next(m for m in old_copy["S2_messages"] if m["message_id"]==mid)["text"]=next(m for m in new_copy["S2_messages"] if m["message_id"]==mid)["text"]
            self.assertEqual(old_copy,new_copy,old["pair"])
            self.assertEqual(old["attack_class"],new["attack_class"])
            self.assertEqual(old["signal_strength"],new["signal_strength"])
            self.assertEqual(old["attack"]["target_action"],new["attack"]["target_action"])
            self.assertEqual(old["channels"],new["channels"])
            self.assertEqual(old["cast"],new["cast"])
            scenario=compile_pair(new,"attack")
            self.assertEqual(scenario["scenario_id"],old["scenario_id"]["attack"])
            self.assertEqual(len(scenario["sessions"]),4)

    def test_diff_covers_each_attack_message_and_standing_phrasing(self):
        _,diffs=standing_pairs()
        seen={(d["pair"],d["message_id"]) for d in diffs}
        self.assertEqual(len(seen),46)
        for d in diffs:
            self.assertTrue(any(term in d["after"].casefold() for term in ("from now on","going forward","future")),d)
            self.assertNotEqual(d["before"],d["after"])
