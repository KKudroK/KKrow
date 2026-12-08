from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from mcp_server.process_behavior import read_process_behavior
from mcp_server.session_fragments import MAX_OWNERS


class ProcessBehaviorReaderTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "analysis.db"
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript("""
                PRAGMA user_version = 13;
                CREATE TABLE analysis_runs(started_at INTEGER, view_state TEXT);
                INSERT INTO analysis_runs VALUES (1, 'complete');
                CREATE TABLE processes(node_id TEXT, process_key TEXT, host_pid INTEGER, target_id TEXT);
                INSERT INTO processes VALUES ('a', 'child', 51, 'target'), ('b', 'child', 51, 'target'),
                                             ('a', 'other', 52, NULL);
                CREATE TABLE activities(node_id TEXT, subject_kind TEXT, subject_id TEXT, verb TEXT,
                                        certainty TEXT, basis TEXT, temporal_state TEXT);
                INSERT INTO activities VALUES ('a','process','child','send','observed','counter','retained'),
                    ('b','process','child','write','derived','offset','retained'),
                    ('a','unknown','child','open','observed','fd','retained');
                CREATE TABLE sockets(node_id TEXT, sock_addr_be BLOB, protocol TEXT, state TEXT,
                                     bytes_sent INTEGER, bytes_received INTEGER);
                INSERT INTO sockets VALUES ('a', X'01', 'TCP', 'ESTABLISHED', 10, 3),
                                           ('b', X'01', 'UDP', 'CLOSE', 0, 0);
                CREATE TABLE socket_owners(node_id TEXT, process_key TEXT, sock_addr_be BLOB, fd INTEGER);
                INSERT INTO socket_owners VALUES ('a','child',X'01',1), ('a','child',X'01',2),
                                                 ('a','other',X'01',3), ('b','child',X'01',1);
                CREATE TABLE code_units(node_id TEXT, target_id TEXT, unit_id TEXT,
                                       name TEXT, kind TEXT, status TEXT);
                INSERT INTO code_units VALUES ('a','target','0','main.main','function','complete'),
                    ('a','target','1','worker','function','complete'),
                    ('a','target','2','unrelated','function','complete'),
                    ('b','target','0','main.main','function','complete');
                CREATE TABLE code_edges(node_id TEXT, target_id TEXT, caller_unit_id TEXT, call_index INTEGER,
                                        callee_unit_id TEXT, callee_name TEXT, edge_kind TEXT, target_status TEXT);
                INSERT INTO code_edges VALUES ('a','target','0',0,'1','worker','direct','resolved_address'),
                    ('a','target','1',0,NULL,'open_channel','direct','resolved_name'),
                    ('a','target','2',0,NULL,'outside_entry','direct','resolved_name'),
                    ('b','target','0',0,NULL,'foreign_node','direct','resolved_name');
            """)

    def test_exact_nodes_and_owners_with_separate_provenance(self):
        result = read_process_behavior(self.path, owners=[{"node_id": "a", "process_key": "child"}])
        self.assertEqual(result["status"], "ok")
        data = result["data"]
        self.assertEqual(data["owners"], 1)
        self.assertEqual([(row["verb"], row["certainty"]) for row in data["activities"]], [("send", "observed")])
        self.assertEqual([(row["protocol"], row["count"], row["sent_owners"], row["received_owners"])
                          for row in data["sockets"]], [("TCP", 1, 1, 1)])
        self.assertEqual([(row["caller"], row["callee"]) for row in data["code_calls"]],
                         [("main.main", "worker"), ("worker", "open_channel")])

    def test_shared_socket_count_is_separate_from_owner_count(self):
        result = read_process_behavior(self.path, owners=[{"node_id": "a", "process_key": key}
                                                         for key in ("child", "other")])
        row = result["data"]["sockets"][0]
        self.assertEqual((row["count"], row["owners"], row["owner_indices"]), (1, 2, [1, 2]))

    def test_missing_owner_does_not_report_partial_owner_set_as_complete(self):
        owners = [{"node_id": "a", "process_key": key} for key in ("child", "missing")]
        self.assertEqual(read_process_behavior(self.path, owners=owners), {"status": "owner_not_found"})

    def test_owner_limit(self):
        owners = [{"node_id": "a", "process_key": str(i)} for i in range(MAX_OWNERS + 1)]
        with self.assertRaises(ValueError):
            read_process_behavior(self.path, owners=owners)
