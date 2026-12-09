"""The analyzer manual must describe only what rr-agent can actually pass to rrudrok."""
import json
import unittest
from types import SimpleNamespace

from agent import manual
from agent.cells.query import describe, ground, parse_plan, schema
from agent.cells.query_fixed import run
from agent.router import RouteDecision
from mcp_server import rrudrok_cli
from scripts.scenario_plan import _check, integrated_capabilities


class ManualTests(unittest.TestCase):
    def test_screens_and_selectors_exist_in_the_rrudrok_wrapper(self):
        self.assertTrue(set(manual.VIEWS) <= rrudrok_cli.VIEWS)
        for view in manual.KINDS:
            self.assertIn("kind", rrudrok_cli.COMMANDS[view], view)
        for view in manual.QUERY_VIEWS:
            self.assertIn("query", rrudrok_cli.COMMANDS[view], view)
        from mcp_server.digest import POD_LISTS
        self.assertEqual(set(manual.POD_SECTIONS), set(POD_LISTS))
        for view in manual.POD_VIEWS:
            self.assertIn("pod", rrudrok_cli.GLOBAL_FILTERS[view], view)

    def test_every_screen_and_kind_is_described(self):
        for view in manual.VIEWS:
            self.assertIn(f"- {view}:", manual.VIEW_MANUAL)
        for kinds in manual.KINDS.values():
            for kind in kinds:
                self.assertIn(kind, manual.VIEW_MANUAL)
        for section in manual.POD_SECTIONS:
            self.assertIn(section, manual.VIEW_MANUAL)
        for view, options in rrudrok_cli.OPTIONS.items():
            exposed = options.keys() - rrudrok_cli.INTERNAL_OPTIONS
            self.assertEqual(set(manual.OPTION_WORDS.get(view, {})), exposed)
            for option in exposed:
                self.assertIn(option, manual.VIEW_MANUAL)

    def test_router_uses_compact_guide_and_codeact_uses_detailed_manual(self):
        import inspect
        from agent.cells import query_codeact
        from agent.router import _PLAN_GUIDE, _SYSTEM
        self.assertIn(manual.ROUTE_MANUAL, _SYSTEM)
        self.assertIn(_PLAN_GUIDE, _SYSTEM)
        # Keep the fixed prefix bounded including typed roster and IOC status instructions.
        from agent.router import Router
        self.assertLess(sum(len(m["content"].encode()) for m in Router.prefix()), 19500)
        for view in manual.VIEWS:
            self.assertIn(view, _PLAN_GUIDE)
        # Every kind and option reaches the router with its meaning, not as a bare name.
        for kinds in manual.KINDS.values():
            for kind in kinds:
                self.assertIn(kind, _PLAN_GUIDE)
        for view, options in manual.OPTION_WORDS.items():
            for option in options:
                self.assertRegex(_PLAN_GUIDE, rf"{option}=")
        self.assertNotIn("ATT&CK", _SYSTEM)
        self.assertIn("VIEW_MANUAL", inspect.getsource(query_codeact.run))

    def test_the_need_choice_does_not_reuse_prompt_words(self):
        # 11-28: a choice named 분석 next to "결과 분석" drew all 21 answers.
        from agent.cells.query import request
        from agent.router import _SYSTEM
        self.assertEqual(manual.NEEDS, ("show", "investigate"))
        self.assertNotIn("결과 분석", _SYSTEM)
        self.assertNotIn("분석", request({"run_id": "r1", "focus": {}}))

    def test_container_drift_words_select_the_specific_kind(self):
        plan = {"need": "show", "mode": "fixed", "screens": [{"view": "summary"}]}
        for kind, word in (("overlay_upper_artifact", "쓰기 레이어"), ("tmpfs_artifact", "tmpfs"),
                           ("volume_artifact", "볼륨 실행"), ("encrypted_artifact", "랜섬")):
            for phrase in (word, kind):
                with self.subTest(phrase=phrase):
                    self.assertEqual(ground(plan, f"{phrase} 흔적 보여 줘")["screens"],
                                     [{"view": "drift", "kind": kind}])

    def test_process_layer_is_a_process_selector_separate_from_lifecycle(self):
        variants = schema(combined=False)["properties"]["screens"]["items"]["oneOf"]
        layer_schemas = [branch["properties"] for branch in variants if "exec_layer" in branch["properties"]]
        self.assertEqual(len(layer_schemas), 1)
        self.assertEqual(layer_schemas[0]["view"], {"const": "processes"})
        self.assertEqual(set(layer_schemas[0]["exec_layer"]["enum"]), set(rrudrok_cli.EXEC_LAYERS))
        for guide in (manual.PLAN_SCREENS, manual.VIEW_MANUAL):
            for name in ("--exec-layer", "exec_layer", "exec_backing_path", *rrudrok_cli.EXEC_LAYERS):
                self.assertIn(name, guide)
        screen = {"view": "processes", "exec_layer": "tmpfs", "kind": "live"}
        plan = parse_plan(json.dumps({"need": "show", "screens": [screen]}))
        self.assertEqual(ground(plan, "tmpfs에서 실행 중인 프로세스")["screens"], [screen])
        result = _check({"question": "tmpfs에서 실행 중인 프로세스", "model": screen,
                         "expect": [["processes", "--lifecycle", "live", "--exec-layer", "tmpfs"]]},
                        integrated_capabilities())
        self.assertTrue(result["passed"], result)
        for wrong in (dict(screen, view="drift"), dict(screen, exec_layer="tmp")):
            with self.subTest(screen=wrong), self.assertRaises(ValueError):
                parse_plan(json.dumps({"need": "show", "screens": [wrong]}))

    def test_commands_are_chosen_before_the_need(self):
        # Who the question is about, then the screens, then the need (12-08).
        ordinary, refinement = schema()["oneOf"]
        self.assertEqual(list(ordinary["properties"])[:3], ["target", "screens", "need"])
        self.assertEqual(ordinary["required"], ["target", "screens", "need"])
        self.assertEqual(refinement["required"], ["refine"])
        self.assertEqual(schema(combined=False)["required"], ["screens", "need"])
        self.assertEqual(ordinary["properties"]["screens"]["maxItems"], manual.MAX_SCREENS)

    def test_one_command_is_shown_not_investigated(self):
        # 11-29 EC2: "memfd 흔적 있어?" → investigate with one screen → CodeAct 5 min.
        plan = parse_plan('{"screens":[{"view":"drift","kind":"memfd_fileless"}],"need":"investigate"}')
        self.assertEqual((plan["need"], plan["mode"]), ("show", "fixed"))
        plan = parse_plan('{"screens":[{"view":"drift"},{"view":"timeline"}],"need":"investigate"}')
        self.assertEqual((plan["need"], plan["mode"]), ("investigate", "codeact"))

    def test_plan_keeps_only_selectors_each_screen_accepts(self):
        plan = parse_plan('{"need":"show","screens":[{"view":"drift","kind":"memfd_fileless","query":"python","section":"tree"},'
                          '{"view":"pod","kind":"sharing","section":"tree"},{"view":"secrets","query":"-rf"}]}')
        self.assertEqual(plan, {"need": "show", "mode": "fixed", "screens": [
            {"view": "drift", "kind": "memfd_fileless", "query": "python"}, {"view": "pod", "section": "tree"},
            {"view": "secrets"}]})
        self.assertEqual(describe(plan["screens"][1]), "pod(section=tree)")
        plan = parse_plan('{"need":"investigate","screens":[{"view":"drift"},{"view":"drift"},{"view":"timeline"}]}')
        self.assertEqual(plan, {"need": "investigate", "mode": "codeact", "screens": [{"view": "drift"}, {"view": "timeline"}]})
        plan = parse_plan('{"need":"investigate","screens":[{"view":"drift"},{"view":"drift"}]}')
        self.assertEqual(plan, {"need": "show", "mode": "fixed", "screens": [{"view": "drift"}], "asked": "investigate"})
        for raw in ('{"need":"show","screens":[{"view":"memory"}]}', '{"need":"maybe","screens":[{"view":"pods"}]}',
                    '{"need":"show","screens":[]}', '{"need":"show","screens":[{"view":"pods","x":1}]}',
                    '{"need":"show","screens":[{"view":"pods"}],"why":"x"}',
                    '{"need":"show","screens":[{"view":"a"},{"view":"b"},{"view":"c"},{"view":"d"}]}', "[]"):
            with self.subTest(raw=raw), self.assertRaises((ValueError, TypeError)):
                parse_plan(raw)

    def test_options_refer_to_the_current_question(self):
        cases = (
            # 12-03: an option the question says nothing toward is dropped; a PID is never a port.
            ({"view": "sockets", "option": ["filters", "timewait"], "query": "4042"},
             "PID 4042의 소켓 목록 보여 줘", {"view": "sockets"}),
            ({"view": "sockets", "option": ["filters"]}, "패킷 필터 걸린 소켓 있어?",
             {"view": "sockets", "option": ["filters"]}),
            ({"view": "sockets", "option": ["unlinked"]},
             "3306 포트의 연결 보여 줘", {"view": "sockets", "query": "3306"}),
            ({"view": "pods"}, "페이지 캐시에 남은 삭제 파일 있어?",
             {"view": "files", "option": ["unlinked", "cached"]}),
            ({"view": "conntrack"}, "45.9.150.36 연결 흔적 아직 남아 있어?",
             {"view": "conntrack", "query": "45.9.150.36"}),
            ({"view": "summary"}, "같은 토큰이 여러 파드에 있어?",
             {"view": "secrets", "option": ["cross_pod", "sightings"]}),
            ({"view": "processes", "query": "mysql"}, "종료된 mysql 프로세스 있어?",
             {"view": "processes", "kind": "exited_slab", "query": "mysql"}),
        )
        # The PID is the model's target (12-08), not a number read from the sentence.
        targets = {"PID 4042의 소켓 목록 보여 줘": {"from": "question", "pid": 4042}}
        for item, question, expected in cases:
            with self.subTest(question=question):
                extra = {"target": targets[question]} if question in targets else {}
                parsed = parse_plan(json.dumps({"need": "show", "screens": [item], **extra}), combined=True)
                self.assertEqual(ground(parsed, question)["screens"], [expected])
        # A screen the question names through its condition is added next to the model's own.
        parsed = parse_plan(json.dumps({"need": "show", "screens": [{"view": "between"}]}))
        self.assertEqual(ground(parsed, "같은 토큰이 여러 파드에 있어?")["screens"],
                         [{"view": "between"}, {"view": "secrets", "option": ["cross_pod", "sightings"]}])

    def test_cbpf_filter_owner_is_scoped_to_one_node_and_host_pid(self):
        for nodes in (["edge"], ["edge", "app"]):
            calls = []

            def call(tool, args):
                calls.append((tool, args))
                if tool == "find_rows":
                    return {"status": "ok", "matched": len(nodes),
                            "evidence": {"data": [{"node_id": node, "host_pid": 4042,
                                                  "comm": "pkt-observer"} for node in nodes]}}
                return {"status": "ok", "evidence": {}}

            agent = SimpleNamespace(call=call, state={"run_id": "r1", "focus": {},
                                                      "question": "pkt-observer에 붙은 cBPF 보여 줘"})
            result = run(agent, RouteDecision("query", view="sockets",
                                              filters={"option": ["filters"], "process_comm": "pkt-observer"}))
            with self.subTest(nodes=nodes):
                if len(nodes) == 1:
                    self.assertEqual(result["status"], "ok")
                    self.assertEqual((calls[1][1]["node"], calls[1][1]["pid"]), ("edge", 4042))
                else:
                    self.assertEqual(result["status"], "clarification")
                    self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
