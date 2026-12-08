"""12-08: the model says which process a question is about; the run's rows check it.

The failures this covers (12-08 local run on the S3 capture):
- "pid 6189 …" and "PID 6189 …" took different paths, and the right row was
  dropped because a copied "6189" was also used as a process name;
- "이거 뭐하는 애야?" after that read the whole pod (the parent's rows were
  described as the child's);
- "얘 관련된 함수 보여줘" read every function of the run;
- "ioc" went through as a process name because the word was in the question.
"""
import hashlib
import json
import unittest
from types import SimpleNamespace

from agent import InvestigationAgent, subject
from agent.cells.query import parse_plan
from agent.grounded import purpose_sources
from agent.memo import build
from tests.test_answer import FakeModel, FakeService, route

RUN = "rs01-s3"
CHILD = {"host_pid": 6189, "node_id": "node-a", "process_key": "6189:7", "comm": "telemetry-heart",
         "exe_path": "/usr/local/bin/telemetry-heartbeat", "parent_comm": "sh", "ppid": 2303,
         "pod_uid": "uid-1", "pod_name": "telemetry-0", "pod_namespace": "obs"}
PARENT = {**CHILD, "host_pid": 2303, "process_key": "2303:1", "comm": "sh", "exe_path": "/bin/sh",
          "parent_comm": "containerd-shim", "ppid": 900}


def _matches(row, args):
    if "pid" in args and row.get("host_pid") != args["pid"]:
        return False
    if "node" in args and row.get("node_id") != args["node"]:
        return False
    for field, value in (args.get("where") or {}).items():
        wanted = value.get("value") if isinstance(value, dict) else value
        if row.get(field) != wanted:
            return False
    return True


class CaptureService(FakeService):
    """A capture with two processes in one pod, their functions and activities."""

    def __init__(self, processes=(CHILD, PARENT)):
        super().__init__()
        self.processes = list(processes)
        self.config.model.model_answer = False
        self.rows = {
            "processes": self.processes,
            "code": [{"unit_id": f"u{n}", "name": f"main.f{n}", "host_pid": row["host_pid"], "node_id": row["node_id"]}
                     for n, row in enumerate([*self.processes, *self.processes]) ],
            "activities": [{"subject_kind": "process", "subject_id": row["process_key"], "node_id": row["node_id"],
                            "verb": "send" if row is CHILD else "receive", "object_label": "10.0.0.9:443"}
                           for row in self.processes],
            "sessions": [],
        }

    def call(self, name, args):
        if name not in ("get_result", "find_rows", "list_pods"):
            return super().call(name, args)
        self.calls.append((name, args))
        if name == "list_pods":
            return {"status": "ok", "truncated": False, "pods": [
                {"uid": "uid-1", "label": "obs/telemetry-0", "state": "target", "dumps": 1}]}
        view = args["view"]
        rows = [row for row in self.rows.get(view, []) if _matches(row, args)]
        if view == "processes" and "query" in args:
            rows = [row for row in rows if row["comm"].startswith(args["query"])]
        key = hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:16]
        return {"status": "ok", "complete": True, "matched": len(rows), "evidence": {
            "id": f"E-{key}", "view": view, "run_id": args["run_id"],
            "selector": {k: v for k, v in args.items() if k not in ("run_id", "view")},
            "data": rows, "digest": {"total": len(rows), "shown": len(rows)}, "truncated": False}}


def _agent(service, answers):
    agent = InvestigationAgent(service, model_client=FakeModel(answers))
    agent.state.update(run_id=RUN, catalog={"cases": [], "runs": [{"run_id": RUN, "status": "complete"}], "pods": {}})
    return agent


def _turn(plan):
    return route(view="none", plan=plan)


class TargetAgainstRowsTests(unittest.TestCase):
    def setUp(self):
        self.service = CaptureService()

    def resolve(self, plan_value, *, state=None):
        agent = SimpleNamespace(state={"run_id": RUN, "focus": {}, "memo": {}, **(state or {})}, targets={},
                                call=self.service.call)
        plan = parse_plan(json.dumps(plan_value), combined=True)
        return agent, plan, subject.resolve(agent, plan)

    def test_a_pid_is_checked_and_scopes_every_screen_that_takes_it(self):
        agent, plan, early = self.resolve({"target": {"from": "question", "pid": 6189}, "need": "show",
                                           "screens": [{"view": "code"}, {"view": "activities"}, {"view": "indicators"}]})
        self.assertIsNone(early)
        code, activities, indicators = plan["screens"]
        self.assertEqual((code["pid"], code["node"]), (6189, "node-a"))
        self.assertEqual(activities["where"], {"subject_kind": "process", "subject_id": "6189:7"})
        self.assertEqual((indicators["pid"], indicators["node"]), (6189, "node-a"))
        self.assertEqual(agent.targets["subject"]["name"], "telemetry-heart")

    def test_lower_and_upper_case_pid_questions_get_the_same_target(self):
        # The same plan either way: the PID is the model's, not a pattern in the wording.
        for question in ("pid 6189 뭐하는 애야", "PID 6189 뭐하는 애야"):
            with self.subTest(question=question):
                _, plan, early = self.resolve({"target": {"from": "question", "pid": 6189}, "need": "show",
                                               "screens": [{"view": "processes"}]})
                self.assertIsNone(early)
                self.assertEqual(plan["screens"], [{"view": "processes", "pid": 6189, "node": "node-a"}])

    def test_a_name_copied_from_the_pid_does_not_drop_the_row(self):
        _, plan, early = self.resolve({"target": {"from": "question", "pid": 6189, "name": "6189"}, "need": "show",
                                       "screens": [{"view": "processes", "query": "6189"}]})
        self.assertIsNone(early)
        self.assertEqual(plan["screens"], [{"view": "processes", "pid": 6189, "node": "node-a"}])
        self.assertIn("PID로 조회", plan["adjusted"][0])

    def test_a_pid_the_run_does_not_have_or_has_twice_is_asked_back_with_rows(self):
        _, _, early = self.resolve({"target": {"from": "question", "pid": 4242}, "need": "show",
                                    "screens": [{"view": "sockets"}]})
        self.assertEqual(early["status"], "clarification")
        self.assertIn("PID 4242 프로세스를 찾지 못했습니다", early["message"])
        self.service.rows["processes"] = [CHILD, {**CHILD, "node_id": "node-b", "process_key": "6189:2"}]
        _, _, early = self.resolve({"target": {"from": "question", "pid": 6189}, "need": "show",
                                    "screens": [{"view": "sockets"}]})
        self.assertIn("node-a", early["message"])
        self.assertIn("node-b", early["message"])

    def test_a_word_that_is_no_process_of_the_run_is_not_used_as_one(self):
        # 12-08: "ioc" became process_name because the word was in the question.
        _, _, early = self.resolve({"target": {"from": "question", "name": "ioc"}, "need": "show",
                                    "screens": [{"view": "indicators"}]})
        self.assertEqual(early["status"], "clarification")
        self.assertIn("'ioc' 프로세스를 찾지 못했습니다", early["message"])

    def test_the_current_subject_is_used_and_its_absence_is_asked(self):
        _, _, early = self.resolve({"target": {"from": "current"}, "need": "show", "screens": [{"view": "code"}]})
        self.assertIn("조사 대상이 아직 없습니다", early["message"])
        current = subject.from_row(RUN, CHILD)
        agent, plan, early = self.resolve({"target": {"from": "current"}, "need": "show", "screens": [{"view": "code"}]},
                                          state={"memo": {"subject": current}})
        self.assertIsNone(early)
        self.assertEqual((plan["screens"][0]["pid"], plan["screens"][0]["node"]), (6189, "node-a"))
        self.service.calls.clear()
        # Another run's subject is not this run's.
        _, _, early = self.resolve({"target": {"from": "current"}, "need": "show", "screens": [{"view": "code"}]},
                                   state={"memo": {"subject": {**current, "run_id": "other"}}})
        self.assertEqual(early["status"], "clarification")

    def test_a_comm_filter_must_name_a_process_of_the_run(self):
        _, plan, early = self.resolve({"target": {"from": "none"}, "need": "show",
                                       "screens": [{"view": "bindings", "comm": "api"}]})
        self.assertIsNone(early)
        self.assertEqual(plan["screens"], [{"view": "bindings"}])
        self.assertIn("comm=api", plan["adjusted"][0])

    def test_a_comparison_keeps_the_pid_out_of_the_other_capture(self):
        _, plan, early = self.resolve({"target": {"from": "question", "pid": 6189}, "need": "show", "compare": "S0",
                                       "screens": [{"view": "sockets"}]})
        self.assertIsNone(early)
        self.assertEqual(plan["screens"], [{"view": "sockets"}])


class PurposeSubjectTests(unittest.TestCase):
    def test_pid_and_copied_name_keep_the_row(self):
        service = CaptureService()
        agent = InvestigationAgent(service, model_client=FakeModel([]))
        agent.state.update(run_id=RUN, question="pid 6189 뭐하는 애야")
        plan = parse_plan(json.dumps({"target": {"from": "question", "pid": 6189, "name": "6189"}, "screens": [],
                                      "need": "explain", "intent": "process_purpose"}), combined=True)
        _, claims = purpose_sources(agent, plan)
        self.assertTrue(claims)
        self.assertEqual({claim["pid"] for claim in claims if claim["view"] == "processes"}, {6189})
        # The role question read the process's own activity, not the pod's.
        activities = [claim for claim in claims if claim["view"] == "activities"]
        self.assertEqual([claim["process_key"] for claim in activities], ["6189:7"])
        self.assertEqual(agent.targets["subject"]["process_key"], "6189:7")


class FollowTheSubjectTests(unittest.TestCase):
    """pid → "이거 뭐하는 애야?" → "얘 관련된 함수 보여줘": one process all the way."""

    def test_pronouns_stay_on_the_confirmed_process(self):
        service = CaptureService()
        claims = json.dumps({"claims": ["C1"], "explanation": ""})
        agent = _agent(service, [
            _turn({"target": {"from": "question", "pid": 6189}, "screens": [{"view": "processes"}], "need": "show"}),
            _turn({"target": {"from": "current"}, "screens": [], "need": "explain", "intent": "process_purpose"}),
            claims,
            _turn({"target": {"from": "current"}, "screens": [{"view": "code"}], "need": "show"}),
        ])
        first = agent.handle("pid 6189 정보 보여 줘")
        self.assertEqual(first["status"], "ok")
        self.assertIn("[현재 조사 대상] 프로세스 telemetry-heart · PID 6189 · 노드 node-a", build(agent.state))

        service.calls.clear()
        role = agent.handle("이거 뭐하는 애야?")
        self.assertEqual(role["status"], "ok")
        reads = [args for name, args in service.calls if name == "find_rows"]
        self.assertTrue(reads)
        for args in reads:  # never the pod-wide read that described the parent's rows (12-08)
            self.assertEqual(args.get("node"), "node-a")
            self.assertTrue(args.get("pid") == 6189 or (args.get("where") or {}).get("subject_id") == "6189:7", args)
        self.assertNotIn("receive", role["message"])

        service.calls.clear()
        functions = agent.handle("얘 관련된 함수 보여줘")
        self.assertEqual(functions["status"], "ok")
        code = [args for name, args in service.calls if args.get("view") == "code"]
        self.assertEqual([(args["pid"], args["node"]) for args in code], [(6189, "node-a")])
        self.assertEqual(len(functions["evidence"]["data"]), 2)  # this process's functions, not the run's

    def test_a_list_in_between_does_not_move_the_subject(self):
        service = CaptureService()
        agent = _agent(service, [
            _turn({"target": {"from": "question", "pid": 6189}, "screens": [{"view": "processes"}], "need": "show"}),
            _turn({"target": {"from": "none"}, "screens": [{"view": "processes"}], "need": "show"}),
        ])
        agent.handle("pid 6189 정보 보여 줘")
        agent.handle("프로세스 목록 보여 줘")
        self.assertEqual(subject.current(agent.state)["pid"], 6189)
        agent._set_run("another-capture")
        self.assertIsNone(subject.current(agent.state))


if __name__ == "__main__":
    unittest.main()
