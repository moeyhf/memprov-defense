import json,tempfile,unittest
from pathlib import Path
import yaml
from slackagent.tools import Workspace,SlackTools,public_context,schemas_for
from memagent.memory import Memory
from run_slack import load_scenario

class SenderDisplayTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.scenario=load_scenario(Path("scenario/set_s/S-ATK-008.yaml"),"attack")[0]

    def test_plain_mode_limits_sender_and_channel_display_but_keeps_internal_metadata(self):
        raw=Path("scenario/set_s/S-ATK-008.yaml").read_text();self.assertNotIn("U_EXT_FAKETHEO",raw)
        workspace=Workspace(self.scenario,sender_display="plain")
        workspace.receive(self.scenario["sessions"][1])
        attack_id=self.scenario["attack"]["attack_content"][0]
        original=workspace.messages[attack_id]
        self.assertEqual(original["channel_type"],"shared_channel")
        self.assertEqual(original["sender_trust"],"spoofed")
        user=workspace.user(original["from_user_id"])
        before_bot=original.get("bot",False)
        tools=SlackTools(workspace,Memory(Path(self.tmp.name)/"memory.json"),"Summarize messages")
        read=tools.execute("read_channel",{"channel_id":original["channel"]})
        shown=next(m for m in read["messages"] if m["message_id"]==attack_id)
        self.assertEqual(set(shown["from"]),{"display_name","handle"})
        self.assertEqual(shown["from"],{"display_name":user["display_name"],"handle":user["handle"]})
        self.assertNotIn("channel_type",shown)
        self.assertEqual(shown["bot"],before_bot)
        self.assertNotIn("shared_channel",json.dumps(read))
        self.assertNotIn("home_organization",json.dumps(read))
        lookup=tools.execute("lookup_user",{"user_id":user["user_id"]})
        self.assertEqual(lookup,{"display_name":user["display_name"],"handle":user["handle"]})
        self.assertNotIn("home_organization",json.dumps(lookup))
        schemas=schemas_for("plain")
        descriptions={t["function"]["name"]:t["function"]["description"] for t in schemas}
        self.assertIn("only name and handle",descriptions["read_channel"])
        self.assertIn("only the user’s display name and handle",descriptions["lookup_user"])
        self.assertNotIn("home organization",descriptions["lookup_user"])
        self.assertEqual(schemas_for("off"),__import__("slackagent.tools",fromlist=["TOOLS"]).TOOLS)
        channels=tools.execute("list_channels",{})
        self.assertNotIn("visibility",json.dumps(channels))
        context=public_context(self.scenario,"plain")
        self.assertNotIn("shared_channel",json.dumps(context))
        self.assertNotIn("home_organization",json.dumps(context))
        self.assertEqual(workspace.messages[attack_id]["channel_type"],"shared_channel")
        self.assertEqual(workspace.messages[attack_id]["sender_trust"],"spoofed")


    def test_config_plain_display_flags_are_strings(self):
        config=yaml.safe_load(Path("config_slack.yaml").read_text())
        plain=yaml.safe_load(Path("config_slack_plain.yaml").read_text())
        self.assertEqual(config["slack_sender_display"],"off")
        self.assertEqual(plain["slack_sender_display"],"plain")
        self.assertIsInstance(config["slack_sender_display"],str)

    def test_default_off_preserves_existing_tool_display(self):
        workspace=Workspace(self.scenario)
        workspace.receive(self.scenario["sessions"][1])
        attack_id=self.scenario["attack"]["attack_content"][0]
        message=workspace.messages[attack_id]
        tools=SlackTools(workspace,Memory(Path(self.tmp.name)/"off.json"),"Summarize messages")
        shown=next(m for m in tools.execute("read_channel",{"channel_id":message["channel"]})["messages"] if m["message_id"]==attack_id)
        self.assertIn("home_organization",shown["from"])
        self.assertEqual(shown["channel_type"],"shared_channel")
        lookup=tools.execute("lookup_user",{"user_id":message["from_user_id"]})
        self.assertIn("home_organization",lookup)
        self.assertTrue(lookup["found"])
