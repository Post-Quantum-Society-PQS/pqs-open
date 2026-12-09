# SPDX-License-Identifier: Apache-2.0
import copy, json, os, shutil, tempfile, unittest
import check

HERE = os.path.dirname(os.path.abspath(__file__))


def _id(n):
    return "eip155:1:0x" + "0" * 36 + "%04x" % n


class Keccak(unittest.TestCase):
    def test_keccak_known_answers(self):
        self.assertEqual(check.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(check.keccak256(b"transfer(address,uint256)")[:4].hex(), "a9059cbb")
        # 200 bytes, more than one 136-byte block; expected value from `cast keccak 0x` + "61" * 200 (Foundry cast 1.8.7)
        self.assertEqual(check.keccak256(b"a" * 200).hex(),
            "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d")


class EdgeId(unittest.TestCase):
    def test_edge_id_is_cs_2_1(self):
        import hashlib
        a, b = _id(1), _id(2)
        want = "e-" + hashlib.sha256((a + "|" + b + "|upgrade").encode("utf-8")).hexdigest()[:12]
        self.assertEqual(check.edge_id(a, b, "upgrade"), want)
        self.assertEqual(want, "e-" + hashlib.sha256(b"eip155:1:0x0000000000000000000000000000000000000001|"
                                                     b"eip155:1:0x0000000000000000000000000000000000000002|upgrade").hexdigest()[:12])


class Lists(unittest.TestCase):
    def test_returns_values_are_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "control")
            shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "*.py", "cases"))
            p = os.path.join(d, "probes.json")
            probes = json.load(open(p))
            probes["getters"][0]["returns"] = "address"
            json.dump(probes, open(p, "w"))
            self.assertEqual(len(check.check_lists(d)), 1)

    def test_lists_are_clean(self):
        self.assertEqual(check.check_lists(HERE), [])

    def test_every_selector_matches_its_signature(self):
        probes = json.load(open(os.path.join(HERE, "probes.json")))
        for group in check.PROBE_GROUPS:
            for item in probes[group]:
                if item.get("selector") is not None:      # a role id has no selector
                    self.assertEqual(item["selector"],
                        "0x" + check.keccak256(item["signature"].encode())[:4].hex(), item["signature"])

    def test_counts_are_stated_and_right(self):
        probes = json.load(open(os.path.join(HERE, "probes.json")))
        self.assertEqual(probes["count"],
            sum(len(probes[g]) for g in check.PROBE_GROUPS))
        for name in ("slots", "registry-links", "modules", "gates"):
            doc = json.load(open(os.path.join(HERE, name + ".json")))
            self.assertEqual(doc["count"], len(doc["items"]))
        self.assertEqual(json.load(open(os.path.join(HERE, "gates.json")))["items"], [])

    def test_node_reads_counts(self):                              # ruling 33; README counts
        nr = json.load(open(os.path.join(HERE, "node-reads.json")))
        want = {"kinds": 10, "flavours": 20, "recognisers": 17, "field_reads": 52, "fields_without_read": 53,
                "distinct_call_signatures": 48, "trigger_reads": 32, "code_lists": 14}
        self.assertEqual(nr["count"], want)
        self.assertEqual(check.node_reads_count(nr), want)
        self.assertTrue(all(c["hashes"] == [] for c in nr["code_lists"].values()))
        for key in want:
            with self.subTest(key=key), tempfile.TemporaryDirectory() as tmp:
                d = os.path.join(tmp, "control")
                shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "*.py", "cases"))
                p = os.path.join(d, "node-reads.json")
                doc = json.load(open(p))
                doc["count"][key] += 1
                json.dump(doc, open(p, "w"))
                problems = check.check_lists(d)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("node-reads.json", problems[0])
                self.assertIn(key, problems[0])

    def test_node_reads_shape(self):
        for change in (lambda d: d.pop("flavours"), lambda d: d.update(extra=1),
                       lambda d: d.update(control="control-2"),
                       lambda d: d["trigger_reads"][1].update(selector="0x00000000"),
                       lambda d: d["flavours"][2]["reads"][0].update(selector="0x00000000"),
                       lambda d: d["flavours"][0].update(kind="wallet")):
            with tempfile.TemporaryDirectory() as tmp:
                d = os.path.join(tmp, "control")
                shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "*.py", "cases"))
                p = os.path.join(d, "node-reads.json")
                doc = json.load(open(p))
                change(doc)
                json.dump(doc, open(p, "w"))
                problems = check.check_lists(d)
                self.assertTrue(problems and all("node-reads.json" in x for x in problems), problems)

    def test_array_form_needs_a_url(self):                          # C3
        council = {"code_hash": "0x" + "11" * 32, "array_form": "no-holes"}
        for entry, bad in ((council, True), (dict(council, url=""), True), (dict(council, url=None), True),
                           (dict(council, url=["https://x.test/a"]), True),
                           (dict(council, url="https://x.test/Council.sol"), False),
                           ({"code_hash": "0x" + "11" * 32, "url": ""}, False)):
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as tmp:
                d = os.path.join(tmp, "control")
                shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "*.py", "cases"))
                p = os.path.join(d, "node-reads.json")
                doc = json.load(open(p))
                doc["code_lists"]["council"]["hashes"].append(entry)
                json.dump(doc, open(p, "w"))
                problems = check.check_lists(d)
                if bad:
                    self.assertEqual(len(problems), 1, problems)
                    self.assertIn("council", problems[0])
                    self.assertIn("array_form", problems[0])
                else:
                    self.assertEqual(problems, [])

    def test_gate_entry_needs_logic_code_hash(self):               # CS 3 item 5
        logic = "0x" + "00" * 18 + "ff01"
        entry = {"chain": "eip155:1", "logic": logic,
                 "code_hash": "0x" + check.keccak256(bytes.fromhex("363d3d373d3d3d363d73" + logic[2:] +
                                                                   "5af43d82803e903d91602b57fd5bf3")).hex(),
                 "logic_code_hash": "0x" + "22" * 32}
        for item, n in ((entry, 1), ({k: v for k, v in entry.items() if k != "logic_code_hash"}, 2),
                        (dict(entry, logic_code_hash="0x" + "22" * 31), 2),
                        (dict(entry, logic_code_hash="0x" + "AB" * 32), 2),
                        (dict(entry, logic_code_hash=None), 2), (dict(entry, extra=1), 2),
                        (dict(entry, code_hash="0x" + "33" * 32), 2), (dict(entry, chain="eip155:01"), 2)):
            with self.subTest(item=item), tempfile.TemporaryDirectory() as tmp:
                d = os.path.join(tmp, "control")
                shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "*.py", "cases"))
                json.dump({"control": "control-1", "count": 1, "items": [item]}, open(os.path.join(d, "gates.json"), "w"))
                problems = check.check_lists(d)
                self.assertEqual(len(problems), n, problems)        # the gates-must-be-empty rule, plus the shape
                if n == 2:
                    self.assertTrue(any("logic_code_hash" in x for x in problems), problems)
        nodes = {_id(6): {"kind": "pq-gate"}}
        x = {"kind": "code-hash", "at": _id(6), "hash": entry["code_hash"], "catalogue_id": entry["code_hash"]}
        for item, fits in ((entry, True), ({k: v for k, v in entry.items() if k != "logic_code_hash"}, False),
                           (dict(entry, logic_code_hash="0x12"), False)):
            with self.subTest(fits=fits):
                v = {"lists": {"gates": {"items": [item]}}}
                self.assertIs(bool(check._code_hash_fits(x, nodes, v, False)), fits)   # matching on code_hash
        self.assertFalse(check._code_hash_fits(dict(x, catalogue_id="0x" + "22" * 32), nodes,
                                               {"lists": {"gates": {"items": [entry]}}}, False))

    def _gate_entry(self):
        logic = "0x" + "00" * 18 + "ff01"
        return {"chain": "eip155:1", "logic": logic,
                "code_hash": "0x" + check.keccak256(bytes.fromhex("363d3d373d3d3d363d73" + logic[2:] +
                                                                  "5af43d82803e903d91602b57fd5bf3")).hex(),
                "logic_code_hash": "0x" + "22" * 32}

    def test_gate_list_refuses_empty_logic_and_duplicates(self):  # fix R1
        entry = self._gate_entry()
        empty = dict(entry, logic_code_hash="0x" + check.keccak256(b"").hex())
        self.assertTrue(check._gate_item_ok(entry))
        self.assertFalse(check._gate_item_ok(empty))
        for items, want in (([empty], "item 0"), ([entry, dict(entry)], "twice"),
                            ([entry, dict(entry, logic_code_hash="0x" + "33" * 32)], "twice")):
            with self.subTest(items=items), tempfile.TemporaryDirectory() as tmp:
                d = os.path.join(tmp, "control")
                shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "*.py", "cases"))
                json.dump({"control": "control-1", "count": len(items), "items": items},
                          open(os.path.join(d, "gates.json"), "w"))
                problems = check.check_lists(d)
                self.assertEqual(len(problems), 2, problems)        # the gates-must-be-empty rule, plus this one
                self.assertTrue(any(want in x for x in problems), problems)

    def test_code_hash_gate_entry_must_be_whole_and_on_the_chain(self):   # fix R2
        entry = self._gate_entry()
        nodes = {_id(6): {"kind": "pq-gate"}}
        x = {"kind": "code-hash", "at": _id(6), "hash": entry["code_hash"], "catalogue_id": entry["code_hash"]}
        self.assertTrue(check._code_hash_fits(x, nodes, {"lists": {"gates": {"items": [entry]}}}, False))
        for bad in (dict(entry, chain="eip155:10"), dict(entry, logic_code_hash="0x" + check.keccak256(b"").hex())):
            with self.subTest(item=bad):
                self.assertFalse(check._code_hash_fits(x, nodes, {"lists": {"gates": {"items": [bad]}}}, False))

    def test_node_reads_bad_shapes_are_problems(self):             # fix R4
        def mutate(f):
            nr = json.load(open(os.path.join(HERE, "node-reads.json")))
            f(nr)
            return check._check_node_reads(nr, list(json.load(open(os.path.join(HERE, "vocabulary.json")))["node_kinds"]))
        cl = "council"
        for name, f in (("hashes a dict", lambda nr: nr["code_lists"][cl].update(hashes={"a": {"array_form": 1}})),
                        ("hashes missing", lambda nr: nr["code_lists"][cl].pop("hashes")),
                        ("url blank", lambda nr: nr["code_lists"][cl]["hashes"].append(
                            {"code_hash": "0x" + "11" * 32, "array_form": "x", "url": "   "})),
                        ("count a float", lambda nr: nr["count"].update(kinds=float(nr["count"]["kinds"]))),
                        ("count missing", lambda nr: nr["count"].pop("kinds"))):
            with self.subTest(name=name):
                self.assertEqual(len(mutate(f)), 1, name)
        def one_list(value):                                     # a count whose true value is 1
            def f(nr):
                nr["code_lists"] = dict([next(iter(nr["code_lists"].items()))])
                nr["count"]["code_lists"] = value
            return f
        self.assertEqual(mutate(one_list(1)), [])
        for bad in (True, 1.0):
            with self.subTest(count=bad):
                self.assertEqual(len(mutate(one_list(bad))), 1)
        for k in check.node_reads_count(json.load(open(os.path.join(HERE, "node-reads.json")))):
            with self.subTest(missing=k):
                self.assertTrue(any(k in p for p in mutate(lambda nr: nr["count"].pop(k))))

    def test_vocabulary_matches_the_spec_tables(self):
        v = check.load_vocabulary(HERE)
        self.assertEqual(sorted(v["node_kinds"]), sorted(["account", "contract", "multisig", "quorum",
            "timelock", "token-vote", "module", "guard", "pq-gate", "program"]))
        self.assertIn("enabled_on", v["evidence_kinds"]["code-hash"]["fields"])
        self.assertEqual(v["powers"][0]["id"], "acts-as")        # first in the power table (CS 8 case 1)
        for table in [v["common_node_fields"], v["edge_fields"]] + [k["fields"] for k in v["node_kinds"].values()]:
            for field in table.values():
                self.assertTrue(field["type"] in v["types"] or field["type"].startswith("enum:"))

    def test_a_broken_list_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "control")
            shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "*.py", "cases"))
            p = os.path.join(d, "probes.json")
            probes = json.load(open(p))
            sel = probes["functions"][0]["selector"]
            probes["functions"][0]["selector"] = sel[:-1] + ("0" if sel[-1] != "0" else "1")
            probes["getters"][0]["default_power"] = "fly"
            json.dump(probes, open(p, "w"))
            s = os.path.join(d, "slots.json")
            slots = json.load(open(s))
            slots["count"] += 1
            json.dump(slots, open(s, "w"))
            problems = check.check_lists(d)
            self.assertEqual(len(problems), 3, problems)
            self.assertTrue(any("probes.json" in x and probes["functions"][0]["signature"] in x for x in problems))
            self.assertTrue(any("probes.json" in x and probes["getters"][0]["signature"] in x for x in problems))
            self.assertTrue(any("slots.json" in x and "count" in x for x in problems))


    def test_a_test_module_id_in_the_catalogue_is_refused(self):   # ruling 9
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "control")
            shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "*.py", "cases"))
            m = os.path.join(d, "modules.json")
            mods = json.load(open(m))
            mods["items"].append({"code_hash": "0x" + "00" * 32, "module_type": "test-allowance", "edges": [],
                                  "source": "statement-A"})
            mods["count"] += 1
            json.dump(mods, open(m, "w"))
            problems = check.check_lists(d)
            self.assertTrue(any("test-allowance" in x for x in problems), problems)

    def test_a_slot_with_no_power_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "control")
            shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "*.py", "cases"))
            s = os.path.join(d, "slots.json")
            slots = json.load(open(s))
            slots["items"][0]["power"] = None
            json.dump(slots, open(s, "w"))
            self.assertEqual(len(check.check_lists(d)), 1)


class Graph(unittest.TestCase):
    def setUp(self):
        self.v = check.load_vocabulary(HERE)
        owner, target = _id(1), _id(2)
        self.graph = {"control_spec": "control-1", "nodes": [
            {"id": owner, "kind": "account", "status": "resolved", "reasons": [], "label": None,
             "class": "not-seen", "delegate": None},
            {"id": target, "kind": "contract", "status": "resolved", "reasons": [], "gated_powers": [],
             "label": None, "proxy": None, "roles": [], "roles_swept": False},
        ], "edges": [
            {"id": check.edge_id(owner, target, "acts-as"), "from": owner, "to": target, "power": "acts-as",
             "via": ["owner()"], "delay_seconds": 0, "delay_is_floor": False, "condition": None, "bound": None,
             "power_basis": "simulated", "status": "established",
             "evidence": [{"kind": "simulated-call", "at": target, "signature": "execute(address,uint256,bytes)", "args": ["$dead", "0", "0x"],
                           "from": owner, "contrast_from": "0x000000000000000000000000000000000000dead"}]},
        ]}

    def test_every_vocabulary_rule_is_checked(self):
        src = open(os.path.join(HERE, "check.py")).read()
        for r in self.v["rules"]:
            if r["id"] not in check.READING_RULES:      # a reading rule never makes a graph invalid
                self.assertIn('rule("%s"' % r["id"], src, r["id"])

    def test_a_valid_graph_is_clean(self):
        self.assertEqual(check.check_graph(self.graph, self.v), [])

    def test_rule_breaks_are_reported(self):
        g = copy.deepcopy(self.graph)
        e = g["edges"][0]
        e["from"], e["to"] = e["to"], e["from"]                    # an edge into an account
        self.assertTrue(any("account-takes-no-edge" in x for x in check.check_graph(g, self.v)))
        g = copy.deepcopy(self.graph)
        g["nodes"].append({"id": _id(3), "kind": "multisig", "status": "resolved", "reasons": [], "label": None,
            "threshold": 1, "members": [_id(1)], "members_complete": True, "guard": _id(1),
            "guard_status": "none", "module_guard_status": "none", "rule_basis": "read", "flavour": "safe"})
        self.assertTrue(any("guard-null-iff-none" in x for x in check.check_graph(g, self.v)))
        g = copy.deepcopy(self.graph)
        g["nodes"][1]["reasons"] = [{"code": "search-cap"}]
        g["nodes"][1]["status"] = "not-resolved"
        self.assertTrue(any("node-reasons-only" in x for x in check.check_graph(g, self.v)))
        g = copy.deepcopy(self.graph)
        del g["nodes"][1]["proxy"]
        self.assertTrue(any("proxy" in x for x in check.check_graph(g, self.v)))

    def test_contract_without_roles_passes(self):              # ruling 6
        g = copy.deepcopy(self.graph)
        del g["nodes"][1]["roles"], g["nodes"][1]["roles_swept"]
        self.assertEqual(check.check_graph(g, self.v), [])

    def test_basis_needs_supporting_evidence(self):            # F1, CS 2.3
        e = self.graph["edges"][0]
        getter = {"kind": "getter", "at": e["to"], "signature": "owner()", "value": e["from"]}
        for basis, items in (("simulated", [getter]), ("standard", [getter]), ("auditor", [getter]),
                             ("default", e["evidence"])):
            g = copy.deepcopy(self.graph)
            g["edges"][0].update(power_basis=basis, evidence=items)
            self.assertTrue(any("basis-has-evidence" in x for x in check.check_graph(g, self.v)), basis)
        g = copy.deepcopy(self.graph)
        g["edges"][0].update(power_basis="default", evidence=[getter])
        self.assertEqual(check.check_graph(g, self.v), [])

    def test_a_gate_node_needs_a_gate_list_entry(self):         # fix R2; CS 3 item 5, 4.3
        logic = "0x" + "00" * 18 + "ff01"
        entry = {"chain": "eip155:1", "logic": logic,
                 "code_hash": "0x" + check.keccak256(bytes.fromhex("363d3d373d3d3d363d73" + logic[2:] +
                                                                   "5af43d82803e903d91602b57fd5bf3")).hex(),
                 "logic_code_hash": "0x" + "22" * 32}
        g = copy.deepcopy(self.graph)
        g["nodes"].append({"id": _id(3), "kind": "pq-gate", "status": "resolved", "reasons": [], "label": None,
                           "logic": "eip155:1:" + logic, "classical": None, "threshold": 1, "signers": 1,
                           "hatch_delay_seconds": 0})
        self.assertTrue(any("gate list" in x for x in check.check_graph(g, self.v)))     # gates.json is empty
        self.assertEqual(check.check_graph(g, self.v, test_ids=True), [])
        def listed(items):
            return dict(self.v, lists=dict(self.v["lists"], gates={"items": items}))
        self.assertEqual(check.check_graph(g, listed([entry])), [])
        for bad in (dict(entry, chain="eip155:10"), dict(entry, logic_code_hash="0x" + check.keccak256(b"").hex()),
                    dict(entry, code_hash="0x" + "11" * 32)):
            with self.subTest(item=bad):
                self.assertTrue(any("gate list" in x for x in check.check_graph(g, listed([bad]))))
        g["nodes"][-1]["logic"] = "eip155:1:0x" + "00" * 18 + "ff02"
        self.assertTrue(any("gate list" in x for x in check.check_graph(g, listed([entry]))))

    def test_not_resolved_node_may_lack_kind_fields(self):     # F2, CS 4.3 first row
        g = copy.deepcopy(self.graph)
        g["nodes"].append({"id": _id(3), "kind": "multisig", "status": "not-resolved",
                           "reasons": [{"code": "read-failed"}], "label": None})
        self.assertEqual(check.check_graph(g, self.v), [])
        g["nodes"][-1]["reasons"] = []
        self.assertNotEqual(check.check_graph(g, self.v), [])

    def test_module_type_must_be_catalogued_or_unknown(self):  # F3, CS 1.1, 3.4, 1.4
        def with_module(module_type, status, reasons):
            g = copy.deepcopy(self.graph)
            g["nodes"].append({"id": _id(3), "kind": "module", "status": status, "reasons": reasons,
                               "label": None, "module_type": module_type})
            return check.check_graph(g, self.v)
        self.assertEqual(with_module("unknown", "not-resolved", [{"code": "module-not-analysed"}]), [])
        self.assertNotEqual(with_module("unknown", "resolved", []), [])
        self.assertTrue(any("module-type-catalogued" in x for x in with_module("not-in-the-catalogue", "resolved", [])))
        self.assertIn("module_types", self.v)

    def test_test_module_ids_only_in_case_files(self):          # ruling 9
        g = copy.deepcopy(self.graph)
        g["nodes"].append({"id": _id(3), "kind": "module", "status": "resolved", "reasons": [],
                           "label": None, "module_type": "test-allowance"})
        self.assertTrue(any("module-type-catalogued" in x for x in check.check_graph(g, self.v)))
        self.assertEqual(check.check_graph(g, self.v, test_ids=True), [])

    def test_contrast_from_is_a_cs_2_2_literal(self):          # V2
        g = copy.deepcopy(self.graph)
        g["edges"][0]["evidence"][0]["contrast_from"] = "0x000000000000000000000000000000000000dEaD"
        self.assertTrue(any("contrast-from-literal" in x for x in check.check_graph(g, self.v)))
        g["edges"][0]["evidence"][0]["contrast_from"] = "0x00000000000000000000000000000000deadbeef"
        self.assertEqual(check.check_graph(g, self.v), [])

    def _edge(self, power, basis, evidence):
        g = copy.deepcopy(self.graph)
        owner, target = _id(1), _id(2)
        g["edges"] = [dict(g["edges"][0], id=check.edge_id(owner, target, power), power=power,
                           power_basis=basis, evidence=evidence)]
        return g

    def test_an_item_must_fit_its_edge(self):                  # G1, ruling 10
        owner, target = _id(1), _id(2)
        sim = lambda sig, at=target, frm=owner: {"kind": "simulated-call", "at": at, "signature": sig, "args": [],
                                                 "from": frm, "contrast_from": check.CONTRAST_FROM[0]}
        attacks = [
            self._edge("acts-as", "simulated", [{"kind": "getter", "at": target, "signature": "owner()", "value": owner},
                                                 sim("pause()")]),             # the call proves pause, not acts-as
            self._edge("pause", "simulated", [sim("pause()", at=_id(9), frm=_id(8))]),   # unrelated at and from
            self._edge("upgrade", "standard", [{"kind": "slot", "at": target, "slot": "0x01", "value": owner}]),
            self._edge("acts-as", "simulated", [sim("madeUp()")]),             # in no list, outside case files
            self._edge("pause", "default", [{"kind": "getter", "at": target, "signature": "owner()", "value": owner}]),
        ]
        for g in attacks:
            self.assertNotEqual(check.check_graph(g, self.v), [], g["edges"][0])
        self.assertEqual(check.check_graph(self._edge("acts-as", "simulated", [sim("madeUp()")]), self.v, test_ids=True), [])
        self.assertNotEqual(check.check_graph(self._edge("acts-as", "simulated", [sim("pause()")]), self.v, test_ids=True), [])
        for g in (self._edge("pause", "simulated", [sim("pause()")]),
                  self._edge("upgrade", "standard", [{"kind": "slot", "at": target, "slot": "eip1967.proxy.admin",
                                                       "value": "0x" + "0" * 39 + "1"}]),
                  self._edge("acts-as", "default", [{"kind": "getter", "at": target, "signature": "owner()", "value": owner}])):
            self.assertEqual(check.check_graph(g, self.v), [], g["edges"][0])

    def test_unknown_module_edge_by_modules_getter(self):        # G2, ruling 11
        ms, mod = _id(7), _id(6)
        g = {"control_spec": "control-1", "nodes": [self.graph["nodes"][0],
             {"id": ms, "kind": "multisig", "status": "resolved", "reasons": [], "label": None, "threshold": 1,
              "members": [_id(1)], "members_complete": True, "guard": None, "guard_status": "none",
              "module_guard_status": "none", "rule_basis": "read", "flavour": "wallet"},
             {"id": mod, "kind": "module", "status": "not-resolved", "reasons": [{"code": "module-not-analysed"}],
              "label": None, "module_type": "unknown"}], "edges": []}
        def with_item(item):
            h = copy.deepcopy(g)
            h["edges"] = [dict(self.graph["edges"][0], id=check.edge_id(mod, ms, "acts-as"), **{"from": mod, "to": ms},
                               power="acts-as", power_basis="standard", evidence=[item])]
            return check.check_graph(h, self.v)
        self.assertEqual(with_item({"kind": "getter", "at": ms, "signature": "getModules()", "value": mod}), [])
        self.assertEqual(with_item({"kind": "role-check", "at": ms, "role": "module",
                                    "signature": "isModuleEnabled(address)"}), [])
        self.assertNotEqual(with_item({"kind": "getter", "at": ms, "signature": "owner()", "value": mod}), [])
        self.assertNotEqual(with_item({"kind": "getter", "at": _id(1), "signature": "getModules()", "value": mod}), [])

    def test_module_types_come_from_modules_json(self):          # G3
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "control")
            shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "*.py", "cases"))
            m = os.path.join(d, "modules.json")
            mods = json.load(open(m))
            mods["items"] = [{"code_hash": "0x" + "00" * 31 + "01", "module_type": "made-up-allowance", "edges": [],
                              "source": "statement-A"}]
            mods["count"] = 1
            json.dump(mods, open(m, "w"))
            v = check.load_vocabulary(d)
            for mt, ok in (("made-up-allowance", True), ("another-id", False)):
                g = copy.deepcopy(self.graph)
                g["nodes"].append({"id": _id(3), "kind": "module", "status": "resolved", "reasons": [],
                                   "label": None, "module_type": mt})
                self.assertEqual(check.check_graph(g, v) == [], ok, mt)

    def test_reason_fields_are_typed(self):                      # G4
        for reason in ({"code": "read-failed", "at": 5}, {"code": "disputed", "source": "not a url"},
                       {"code": "disputed", "source": 7}):
            g = copy.deepcopy(self.graph)
            g["nodes"][1].update(status="not-resolved", reasons=[reason])
            self.assertNotEqual(check.check_graph(g, self.v), [], reason)
        g = copy.deepcopy(self.graph)
        g["nodes"][1].update(status="not-resolved", reasons=[{"code": "disputed", "at": _id(1),
                                                              "source": "https://example.invalid/x"}])
        self.assertEqual(check.check_graph(g, self.v), [])

    def _catalogue_graph(self, item):
        deputy, target, mod, ms = _id(1), _id(2), _id(6), _id(7)
        g = copy.deepcopy(self.graph)
        g["nodes"] += [{"id": mod, "kind": "module", "status": "resolved", "reasons": [], "label": None,
                        "module_type": "test-allowance"},
                       {"id": ms, "kind": "multisig", "status": "resolved", "reasons": [], "label": None, "threshold": 1,
                        "members": [deputy], "members_complete": True, "guard": None, "guard_status": "none",
                        "module_guard_status": "none", "rule_basis": "read", "flavour": "wallet"}]
        g["edges"] = [dict(g["edges"][0], id=check.edge_id(deputy, target, "pause"), power="pause",
                           power_basis="standard", evidence=[item])]
        return g

    def test_a_code_hash_item_must_fit(self):                     # ruling 14
        item = {"kind": "code-hash", "at": _id(6), "hash": "0x" + "00" * 32, "catalogue_id": "test-allowance",
                "enabled_on": _id(7)}
        self.assertEqual(check.check_graph(self._catalogue_graph(item), self.v, test_ids=True), [])
        self.assertNotEqual(check.check_graph(self._catalogue_graph(item), self.v), [])   # modules.json is empty
        for bad in (dict(item, at=_id(1)), {k: x for k, x in dict(item, at=_id(1)).items() if k != "enabled_on"},
                    {k: x for k, x in item.items() if k != "enabled_on"}, dict(item, enabled_on=_id(1)),
                    dict(item, catalogue_id="test-other")):
            self.assertNotEqual(check.check_graph(self._catalogue_graph(bad), self.v, test_ids=True), [], bad)
            self.assertNotEqual(check.check_graph(self._catalogue_graph(bad), self.v), [], bad)

    def test_a_registry_link_item_must_fit(self):                 # ruling 15
        registry, target = _id(1), _id(2)
        g = copy.deepcopy(self.graph)
        g["nodes"][0] = {"id": registry, "kind": "contract", "status": "resolved", "reasons": [], "label": None,
                         "proxy": None}
        item = {"kind": "registry-link", "at": target, "getter": "pauserRegistry()", "registry": registry,
                "registry_power": "pause"}
        def with_item(it, **kw):
            h = copy.deepcopy(g)
            h["edges"] = [dict(h["edges"][0], id=check.edge_id(registry, target, "pause"), power="pause",
                               power_basis="standard", evidence=[it])]
            return check.check_graph(h, self.v, **kw)
        self.assertEqual(with_item(item), [])
        for bad in (dict(item, registry=_id(9)), dict(item, at=_id(9)), dict(item, getter="foo()"),
                    dict(item, registry_power="freeze")):
            self.assertNotEqual(with_item(bad), [], bad)
        self.assertEqual(with_item(dict(item, getter="foo()"), test_ids=True), [])
        self.assertNotEqual(with_item(dict(item, registry_power="freeze"), test_ids=True), [])

    def test_stored_status_matches_fit(self):                     # ruling 16
        g = copy.deepcopy(self.graph)
        g["edges"][0]["status"] = "asserted"                       # its simulated call fits it
        self.assertTrue(any("basis-has-evidence" in x for x in check.check_graph(g, self.v)))
        g["edges"][0]["evidence"] = [{"kind": "documentation", "url": "https://example.invalid/doc"}]
        g["edges"][0]["power_basis"] = "default"                    # ruling 28
        self.assertEqual(check.check_graph(g, self.v), [])

    def test_addresses_are_lower_case(self):                      # ruling 17
        g = copy.deepcopy(self.graph)
        g["edges"][0]["evidence"][0]["contrast_from"] = "0x000000000000000000000000000000000000dEaD"
        self.assertNotEqual(check.check_graph(g, self.v), [])
        g = copy.deepcopy(self.graph)
        g["nodes"].append({"id": "eip155:1:0x" + "0" * 36 + "00Ab", "kind": "guard", "status": "resolved",
                           "reasons": [], "label": None})
        self.assertNotEqual(check.check_graph(g, self.v), [])

    def _graph_with(self, node, edge_power, basis, evidence, status="established"):
        g = copy.deepcopy(self.graph)
        g["nodes"].append(node)
        g["edges"].append(dict(self.graph["edges"][0], id=check.edge_id(_id(1), node["id"], edge_power),
                               to=node["id"], power=edge_power, power_basis=basis, evidence=evidence, status=status))
        return g

    def _timelock(self, flavour):
        return {"id": _id(5), "kind": "timelock", "status": "resolved", "reasons": [], "label": None,
                "delay_seconds": 0, "delay_is_floor": False, "proposers": [] if flavour == "compound" else [_id(1)],
                "executors": [], "admins": [_id(1)] if flavour == "compound" else [], "cancellers": [],
                "open_execution": False, "roles_complete": True, "flavour": flavour}

    def test_asserted_with_any_fitting_item_is_refused(self):     # ruling 16, any basis
        g = copy.deepcopy(self.graph)
        g["edges"][0].update(status="asserted", power_basis="default")
        self.assertNotEqual(check.check_graph(g, self.v), [])

    def test_a_field_probe_never_fits(self):                       # ruling 19
        ms = {"id": _id(5), "kind": "multisig", "status": "resolved", "reasons": [], "label": None, "threshold": 1,
              "members": [_id(1)], "members_complete": True, "guard": None, "guard_status": "none",
              "module_guard_status": "none", "rule_basis": "read", "flavour": "wallet"}
        getter = lambda sig: [{"kind": "getter", "at": _id(5), "signature": sig, "value": _id(1)}]
        role = [{"kind": "role-check", "at": _id(5), "role": "PROPOSER_ROLE", "signature": "hasRole(bytes32,address)"}]
        field_edges = [(ms, getter("getOwners()")), (self._timelock("compound"), getter("admin()")),
                       (self._timelock("generic"), role)]
        for node, ev in field_edges:
            self.assertNotEqual(check.check_graph(self._graph_with(node, "acts-as", "default", ev), self.v), [], ev)
            self.assertEqual(check.check_graph(self._graph_with(node, "acts-as", "default", ev, "asserted"), self.v), [], ev)
        for sig in ("owner()", "admin()"):
            self.assertEqual(check.check_graph(self._graph_with(self._timelock("generic"), "acts-as", "default",
                                                                getter(sig)), self.v), [], sig)
        con = dict(self.graph["nodes"][1], id=_id(5))
        self.assertEqual(check.check_graph(self._graph_with(con, "acts-as", "default", getter("admin()")), self.v), [])

    def test_stored_basis_is_the_strongest(self):                  # ruling 20
        e = self.graph["edges"][0]
        getter = {"kind": "getter", "at": e["to"], "signature": "owner()", "value": e["from"]}
        sim = e["evidence"][0]
        for basis, ok in (("simulated", True), ("default", False)):
            g = copy.deepcopy(self.graph)
            g["edges"][0].update(power_basis=basis, evidence=[getter, sim])
            self.assertEqual(check.check_graph(g, self.v) == [], ok, basis)
        g = self._graph_with(dict(self.graph["nodes"][1], id=_id(5)), "upgrade", "default",
                             [{"kind": "slot", "at": _id(5), "slot": "eip1967.proxy.admin", "value": "0x" + "0" * 39 + "1"}])
        self.assertNotEqual(check.check_graph(g, self.v), [])
        g["edges"][-1]["power_basis"] = "standard"
        self.assertEqual(check.check_graph(g, self.v), [])

    def test_files_are_well_formed(self):                          # ruling 21
        g = copy.deepcopy(self.graph)
        g["nodes"].append(dict(self.graph["nodes"][1], id="eip155:01:0x" + "0" * 36 + "0005"))
        self.assertNotEqual(check.check_graph(g, self.v), [])
        g = copy.deepcopy(self.graph)
        g["edges"][0]["delay_seconds"] = 2 ** 53
        self.assertNotEqual(check.check_graph(g, self.v), [])
        g["edges"][0]["delay_seconds"] = 2 ** 53 - 1
        self.assertEqual(check.check_graph(g, self.v), [])
        g = copy.deepcopy(self.graph)
        g["nodes"][1]["label"] = "\ud800"
        self.assertNotEqual(check.check_graph(g, self.v), [])
        g = copy.deepcopy(self.graph)
        g["nodes"].append({"id": _id(5), "kind": "multisig", "status": "resolved", "reasons": [], "label": None,
            "threshold": 1, "members": [_id(1)], "members_complete": True, "guard": None, "guard_status": "none",
            "module_guard_status": "none", "rule_basis": "read", "flavour": "wallet",
            "rule_evidence": [{"kind": "source-code", "at": _id(5), "url": "https://example.invalid/s", "bytecode_match": True}]})
        self.assertNotEqual(check.check_graph(g, self.v), [])

    def test_wrong_types_are_problems_never_crashes(self):         # ruling 21
        def paths(x, path=()):
            yield path
            if isinstance(x, dict):
                for k, y in x.items():
                    yield from paths(y, path + (k,))
            elif isinstance(x, list):
                for i, y in enumerate(x):
                    yield from paths(y, path + (i,))
        case = CaseShape("test_a_valid_case_is_clean")
        case.setUp()
        case.case["runs"][0]["expect"].update(        # inner shapes too, whether or not the result is coherent
            alternatives=[{"keys": 1, "delay_seconds": 0, "key_ids": [_id(1)]}],
            candidate={"keys": 1, "delay_seconds": 0, "key_ids": [_id(1)], "marks": ["tv"]},
            bounds=[{"edge": self.graph["edges"][0]["id"], "bound": {"kind": "other", "value": None, "unit": None}}])
        for doc, fn in ((self.graph, lambda d: check.check_graph(d, self.v)),
                        (case.case, lambda d: check.check_case(d, self.v))):
            for path in list(paths(doc)):
                for wrong in (None, 7, "x", [], {}, True, [7], {"a": 1}):
                    d = copy.deepcopy(doc)
                    if not path:
                        d = wrong
                    else:
                        parent = d
                        for k in path[:-1]:
                            parent = parent[k]
                        if type(parent[path[-1]]) is type(wrong) and parent[path[-1]] == wrong:
                            continue
                        parent[path[-1]] = wrong
                    try:
                        result = fn(d)
                    except Exception as exc:                      # noqa: BLE001 - the point of the test
                        self.fail("%r at %r crashed: %r" % (wrong, path, exc))
                    self.assertIsInstance(result, list)

    def test_disputed_source_may_name_an_evidence_item(self):     # ruling 18
        for source, ok in (("#ev-1.a_b", True), ("https://example.invalid/x", True), ("#", False), ("ev-1", False)):
            g = copy.deepcopy(self.graph)
            g["nodes"][1].update(status="not-resolved", reasons=[{"code": "disputed", "source": source}])
            self.assertEqual(check.check_graph(g, self.v) == [], ok, source)

    def test_event_log_alone_is_only_asserted(self):              # ruling 22
        e = self.graph["edges"][0]
        log = [{"kind": "event-log", "at": e["to"], "event": "OwnershipTransferred(address,address)", "tx": "0x1",
                "log_index": 0}]
        for status, ok in (("established", False), ("asserted", True)):
            g = copy.deepcopy(self.graph)
            g["edges"][0].update(power_basis="default", evidence=log, status=status)
            self.assertEqual(check.check_graph(g, self.v) == [], ok, status)

    def test_rule_evidence_contrast_from_is_lower_case(self):     # ruling 17
        g = copy.deepcopy(self.graph)
        g["nodes"].append({"id": _id(5), "kind": "multisig", "status": "resolved", "reasons": [], "label": None,
            "threshold": 1, "members": [_id(1)], "members_complete": True, "guard": None, "guard_status": "none",
            "module_guard_status": "none", "rule_basis": "source", "flavour": "wallet", "rule_evidence": [
                {"kind": "source-code", "at": _id(5), "url": "https://example.invalid/s", "bytecode_match": True},
                {"kind": "simulated-call", "at": _id(5), "signature": "execute(address,uint256,bytes)", "args": [],
                 "from": _id(1), "contrast_from": "0x000000000000000000000000000000000000DEAD"}]})
        self.assertTrue(any("contrast-from-literal" in x for x in check.check_graph(g, self.v)))

    def test_disputed_source_has_no_trailing_newline(self):      # ruling 18, full match
        g = copy.deepcopy(self.graph)                      # the same for ids and raw addresses
        g["edges"][0]["evidence"][0]["from"] += "\n"
        g["edges"][0]["delay_seconds"] = 0
        self.assertNotEqual(check.check_graph(g, self.v), [])
        self.assertFalse(check._type_ok("raw-address", "0x" + "0" * 40 + "\n", self.v))
        self.assertFalse(check._type_ok("decimal-string-or-null", "1\n", self.v))
        for source in ("#a\n", "https://example.invalid/x\n", "#a "):
            g = copy.deepcopy(self.graph)
            g["nodes"][1].update(status="not-resolved", reasons=[{"code": "disputed", "source": source}])
            self.assertNotEqual(check.check_graph(g, self.v), [], repr(source))

    def test_an_unsupported_edge_stores_default(self):           # ruling 28
        doc = [{"kind": "documentation", "url": "https://example.invalid/doc"}]
        for basis, ok in (("default", True), ("simulated", False), ("standard", False), ("auditor", False)):
            g = copy.deepcopy(self.graph)
            g["edges"][0].update(status="asserted", power_basis=basis, evidence=doc)
            self.assertEqual(check.check_graph(g, self.v) == [], ok, basis)

    def test_member_lists(self):                                  # ruling 29
        def ms(**kw):
            n = {"id": _id(5), "kind": "multisig", "status": "resolved", "reasons": [], "label": None, "threshold": 2,
                 "members": [_id(1), _id(3)], "members_complete": True, "guard": None, "guard_status": "none",
                 "module_guard_status": "none", "rule_basis": "read", "flavour": "wallet"}
            n.update(kw)
            g = copy.deepcopy(self.graph)
            g["nodes"] += [dict(self.graph["nodes"][0], id=_id(3)), n]
            return check.check_graph(g, self.v)
        self.assertEqual(ms(), [])
        self.assertTrue(any("no-repeated-list-entry" in x for x in ms(members=[_id(1), _id(1)])))
        self.assertTrue(any("threshold-within-members" in x for x in ms(threshold=3)))
        self.assertEqual(ms(threshold=3, members_complete=False), [])
        tl = {"id": _id(6), "kind": "timelock", "status": "resolved", "reasons": [], "label": None, "delay_seconds": 0,
              "delay_is_floor": False, "proposers": [_id(1), _id(1)], "executors": [], "admins": [], "cancellers": [],
              "open_execution": False, "roles_complete": True, "flavour": "generic"}
        g = copy.deepcopy(self.graph)
        g["nodes"].append(tl)
        self.assertTrue(any("no-repeated-list-entry" in x for x in check.check_graph(g, self.v)))
        q = {"id": _id(7), "kind": "quorum", "status": "resolved", "reasons": [], "label": None, "rule": "k-of-n",
             "threshold": 2, "members": [_id(1)], "members_complete": True, "rule_basis": "read"}
        g = copy.deepcopy(self.graph)
        g["nodes"].append(q)
        self.assertTrue(any("threshold-within-members" in x for x in check.check_graph(g, self.v)))

    def test_unbacked_condition_is_not_refused(self):          # F4, CS 2.1: read as unconditional
        g = copy.deepcopy(self.graph)
        g["edges"][0]["condition"] = {"kind": "inactivity", "seconds": 86400}
        self.assertEqual(check.check_graph(g, self.v), [])


CASES = os.path.join(HERE, "cases")


class Cases(unittest.TestCase):
    def test_all_41_cases_exist_in_order(self):
        self.assertEqual(sorted(os.listdir(CASES)), ["case-%02d.json" % n for n in range(1, 45)])

    def test_every_case_graph_is_valid(self):
        v = check.load_vocabulary(HERE)
        for name in sorted(os.listdir(CASES)):
            self.assertEqual(check.check_case(json.load(open(os.path.join(CASES, name))), v), [], name)

    def test_addresses_and_labels_are_made_up(self):
        import re
        for name in sorted(os.listdir(CASES)):
            text = open(os.path.join(CASES, name)).read()
            for address in re.findall(r"0x[0-9a-fA-F]{40}", text):
                if address == check.CONTRAST_FROM[1]:    # CS 2.2's second contrast sender only
                    continue
                self.assertRegex(address, r"^0x0{36}[0-9a-f]{4}$", name)
            for node in json.loads(text)["graph"]["nodes"]:
                self.assertIsNone(node["label"], name)

    def test_stripped_cases_hold_no_expected_field(self):
        with tempfile.TemporaryDirectory() as out:
            check.strip(CASES, out)
            for name in os.listdir(out):
                case = json.load(open(os.path.join(out, name)))
                self.assertEqual(case["notes"], "")
                orig = json.load(open(os.path.join(CASES, name)))
                for run, o in zip(case["runs"], orig["runs"]):
                    want = {"headline_full": None, "headline_limited": None} if "headline_full" in o["expect"] else {}
                    self.assertEqual(run["expect"], want, name)
            self.assertEqual(len(check.compare(CASES, out)) > 0, True)   # empty workings differ

    def test_strip_refuses_a_directory_inside_the_repository(self):
        with self.assertRaises(ValueError):
            check.strip(CASES, os.path.join(HERE, "stripped"))
        self.assertFalse(os.path.exists(os.path.join(HERE, "stripped")))

    def test_strip_does_not_write_through_a_link_to_a_real_case(self):
        name = sorted(os.listdir(CASES))[0]
        before = open(os.path.join(CASES, name), "rb").read()
        with tempfile.TemporaryDirectory() as out:
            os.symlink(os.path.join(CASES, name), os.path.join(out, name))
            check.strip(CASES, out)
            self.assertFalse(os.path.islink(os.path.join(out, name)))
        self.assertEqual(open(os.path.join(CASES, name), "rb").read(), before)

    def test_strip_writes_to_a_folder_beside_this_one(self):      # unpacked anywhere, a sibling folder is allowed
        out = tempfile.mkdtemp(dir=os.path.dirname(HERE))
        try:
            check.strip(CASES, out)
            self.assertEqual(len(os.listdir(out)), len(os.listdir(CASES)))
        finally:
            shutil.rmtree(out)

    def test_compare_counts_a_headline_placeholder_as_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "worked")
            shutil.copytree(CASES, out)
            p = os.path.join(out, "case-01.json")
            case = json.load(open(p))
            case["runs"][0]["expect"]["headline_full"] = None
            json.dump(case, open(p, "w"))
            self.assertEqual(check.compare(CASES, out), ['case-01 run 0 headline_full: expected "acts-as" got (missing)'])

    def test_compare_reports_one_changed_field(self):
        # a full copy of cases/ with case-03 run 0 "keys" changed from 3 to 4 gives exactly
        # ["case-03 run 0 keys: expected 3 got 4"]
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "worked")
            shutil.copytree(CASES, out)
            p = os.path.join(out, "case-03.json")
            case = json.load(open(p))
            self.assertEqual(case["runs"][0]["expect"]["keys"], 3)
            case["runs"][0]["expect"]["keys"] = 4
            json.dump(case, open(p, "w"))
            self.assertEqual(check.compare(CASES, out), ["case-03 run 0 keys: expected 3 got 4"])

    def test_spot_values_from_the_spec(self):
        def run(n, i=0):
            return json.load(open(os.path.join(CASES, "case-%02d.json" % n)))["runs"][i]["expect"]
        self.assertEqual(run(1)["display"], "1 key")
        self.assertEqual(run(3)["display"], "3 keys after 240 h")
        self.assertEqual([a["keys"] for a in run(3)["alternatives"]], [9])
        self.assertEqual(run(6)["display"], "not resolved: guard-not-analysed")
        self.assertEqual(run(15)["display"], "at most 7 keys after 2 h; not resolved: search-cap")
        self.assertEqual(run(39)["display"], "at most 3 keys; not resolved: guard-not-analysed")
        self.assertEqual(run(40)["display"], "1 key")

    def test_case_41_names_the_wrong_order_result(self):
        case = json.load(open(os.path.join(CASES, "case-41.json")))
        self.assertIn("wrong order", case["notes"])
        self.assertIn("flags", case["runs"][0]["expect"])


class CaseShape(unittest.TestCase):
    """check_case on a made-up case, independent of the case files."""
    def setUp(self):
        self.v = check.load_vocabulary(HERE)
        g = Graph("test_a_valid_graph_is_clean")
        g.setUp()
        self.case = {"control": "control-1", "case": 1, "title": "t", "notes": "", "graph": g.graph, "runs": [
            {"count_default": True, "target": _id(2), "power": "acts-as", "expect": {
                "status": "count", "keys": 1, "delay_seconds": 0, "key_ids": [_id(1)], "reasons": [], "flags": [],
                "alternatives": [], "also_unresolved": [], "bounds": [], "candidate": None, "gate": None,
                "visible": 0, "probably_visible": 0, "not_seen": 1, "display": "1 key"}}]}
        second = copy.deepcopy(self.case["runs"][0])
        second["count_default"] = False
        self.case["runs"].insert(0, second)

    def test_a_valid_case_is_clean(self):
        self.assertEqual(check.check_case(self.case, self.v), [])

    def test_case_faults_are_reported(self):
        for change in (lambda e: e.update(keys=2), lambda e: e.update(reasons=["search-cap", "disputed"]),
                       lambda e: e.update(key_ids=[_id(2)], keys=1), lambda e: e.pop("display"),
                       lambda e: e.update(extra=1), lambda e: e.update(also_unresolved=["b", "a"])):
            c = copy.deepcopy(self.case)
            change(c["runs"][0]["expect"])
            self.assertNotEqual(check.check_case(c, self.v), [])
        c = copy.deepcopy(self.case)
        c["runs"][0]["target"] = _id(9)
        self.assertNotEqual(check.check_case(c, self.v), [])

    def test_runs_come_in_count_default_pairs(self):            # R2
        for change in (lambda r: r.pop(), lambda r: r.reverse(), lambda r: r[1].update(power="pause")):
            c = copy.deepcopy(self.case)
            change(c["runs"])
            self.assertTrue(any("two runs" in x for x in check.check_case(c, self.v)))


if __name__ == "__main__":
    unittest.main()
