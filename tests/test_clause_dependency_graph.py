"""M7 依赖追查回归：菱形共享引用、真环路、底条实际状态与受限计数不可区分。

对应任务要求：
- 逐层追查父条引用的基础条，核对其停办/过期/权限可见的实际状态；
- 菱形共享引用放行，只有当前路径上的回边（真环路）拒绝；
- 基础条停办或过期后父条同一裁决内同步失效；
- 权限受限底条产生的对外计数与“无此条”完全一致。
"""

import json
import unittest

from cellarnote.clause_dependencies.clause_dependencies_rules import chain, settings
from cellarnote.clause_dependencies.service import assess
from cellarnote.clause_proof.contracts import Cohort
from cellarnote.lease_editions.contracts import Snapshot
from cellarnote.model import Candidate, Request, record
from tests.fixture import Base


AT = 12000

LOCK_HEADS = [
    {'ref': 'p', 'revision': 1, 'topic': 'lock', 'kind': 'amendment'},
    {'ref': 'b', 'revision': 1, 'topic': 'lock'},
    {'ref': 'c', 'revision': 1, 'topic': 'lock'},
    {'ref': 'd', 'revision': 1, 'topic': 'lock'},
]
TWO_HEADS = LOCK_HEADS[:2]


def make_request(**overrides):
    params = dict(query='换锁', at=AT, region='central', actor='desk', roles=(),
                  facets={'lease_topic': 'lock'})
    params.update(overrides)
    return Request(**params)


def make_row(key, **overrides):
    payload = dict(key=key, revision=1, title=f'{key}换锁条款',
                   body='换锁登记需提交钥匙交接单，生效后通知共同承租人。',
                   region='central', group='tenancy', roles=[], tags=['换锁'],
                   facets={}, starts=10000, ends=20000, attributes={})
    payload.update(overrides)
    return record(payload)


def make_snapshot(heads, rows, holds=None, stamps=None, guard=None):
    policy = {'operation': {'clause_heads': heads}, 'guard': guard or {}}
    return Snapshot(1, 1, 0, 'digest', {}, policy, holds or {}, rows, stamps or {})


def assess_graph(heads, rows, request=None, holds=None, stamps=None, parent_key='parent'):
    snapshot = make_snapshot(heads, rows, holds, stamps)
    candidate = Candidate(parent_key, rows[parent_key], 1.0)
    return assess(snapshot, request or make_request(), [candidate], Cohort())


def operator_evidence(accepted):
    if not accepted:
        return None
    lines = [line for line in accepted[0].evidence if line['type'] == 'operator_check']
    return lines[0] if lines else None


DIAMOND_CLAUSE = {'ref': 'p', 'requires': [
    {'ref': 'b', 'revision': 1, 'requires': [{'ref': 'd', 'revision': 1}]},
    {'ref': 'c', 'revision': 1, 'requires': [{'ref': 'd', 'revision': 1}]},
]}
CYCLE_CLAUSE = {'ref': 'p', 'requires': [
    {'ref': 'b', 'revision': 1, 'requires': [{'ref': 'p', 'revision': 1}]}]}
SIMPLE_CLAUSE = {'ref': 'p', 'requires': [{'ref': 'b', 'revision': 1}]}


class TestGraphTraversal(unittest.TestCase):
    def test_diamond_shared_reference_passes(self):
        parent = make_row('parent', attributes={'clause': DIAMOND_CLAUSE})
        accepted, filtered = assess_graph(LOCK_HEADS, {'parent': parent})
        self.assertEqual(filtered, {})
        self.assertEqual(len(accepted), 1)
        evidence = operator_evidence(accepted)
        self.assertEqual(evidence['support'], 'version_checked')
        # p、b、c、d 四个不同条款各核对一次，共享的 d 不重复计。
        self.assertEqual(evidence['referenced_count'], 4)

    def test_chain_direct_diamond_returns_distinct_count(self):
        bindings = settings({'clause_heads': LOCK_HEADS})
        ok, reason, size = chain(DIAMOND_CLAUSE | {'revision': 1}, bindings, make_request())
        self.assertTrue(ok, reason)
        self.assertEqual(reason, '')
        self.assertEqual(size, 4)

    def test_true_cycle_is_rejected(self):
        parent = make_row('parent', attributes={'clause': CYCLE_CLAUSE})
        accepted, filtered = assess_graph(TWO_HEADS, {'parent': parent})
        self.assertEqual(accepted, [])
        self.assertEqual(filtered, {'REPEATED_CLAUSE_LINK': 1})
        ok, reason, size = chain(CYCLE_CLAUSE | {'revision': 1},
                                  settings({'clause_heads': TWO_HEADS}), make_request())
        self.assertFalse(ok)
        self.assertEqual(reason, 'REPEATED_CLAUSE_LINK')
        self.assertEqual(size, 0)

    def test_shared_node_reached_after_completion_is_not_cycle(self):
        # 同一底条被两个分支引用，但两条路径都不成环。
        clause = {'ref': 'p', 'requires': [
            {'ref': 'b', 'revision': 1},
            {'ref': 'c', 'revision': 1, 'requires': [{'ref': 'b', 'revision': 1}]},
        ]}
        parent = make_row('parent', attributes={'clause': clause})
        accepted, filtered = assess_graph(TWO_HEADS + [{'ref': 'c', 'revision': 1}],
                                          {'parent': parent})
        self.assertEqual(filtered, {})
        self.assertEqual(len(accepted), 1)


class TestBaseActualStatus(unittest.TestCase):
    def parent_with(self, clause=SIMPLE_CLAUSE):
        return make_row('parent', attributes={'clause': clause})

    def test_live_base_passes(self):
        base = make_row('b')
        accepted, filtered = assess_graph(TWO_HEADS, {'parent': self.parent_with(), 'b': base})
        self.assertEqual(filtered, {})
        self.assertEqual(len(accepted), 1)

    def test_hold_stopped_base_invalidates_parent_synchronously(self):
        base = make_row('b')
        holds = {'b': {'key': 'b', 'revision': 1, 'blocked': True, 'reason': '停办'}}
        accepted, filtered = assess_graph(TWO_HEADS, {'parent': self.parent_with(), 'b': base},
                                          holds=holds)
        self.assertEqual(accepted, [])
        self.assertEqual(filtered, {'CLAUSE_LINK_UNAVAILABLE': 1})

    def test_removed_base_tombstone_invalidates_parent(self):
        # 注册表头仍在，但内容行已 remove 并留下墓碑：不能只信注册表放行。
        accepted, filtered = assess_graph(TWO_HEADS, {'parent': self.parent_with()},
                                          stamps={'b': 1})
        self.assertEqual(accepted, [])
        self.assertEqual(filtered, {'CLAUSE_LINK_UNAVAILABLE': 1})

    def test_expired_base_invalidates_parent_and_end_is_exclusive(self):
        base = make_row('b', starts=10000, ends=AT)
        expired, expired_reasons = assess_graph(
            TWO_HEADS, {'parent': self.parent_with(), 'b': base}, request=make_request(at=AT))
        self.assertEqual(expired, [])
        self.assertEqual(expired_reasons, {'CLAUSE_LINK_UNAVAILABLE': 1})
        live, live_reasons = assess_graph(
            TWO_HEADS, {'parent': self.parent_with(), 'b': base}, request=make_request(at=AT - 1))
        self.assertEqual(len(live), 1)
        self.assertEqual(live_reasons, {})

    def test_head_declared_stop_and_window_also_gate(self):
        heads = [{'ref': 'p', 'revision': 1, 'topic': 'lock'},
                 {'ref': 'b', 'revision': 1, 'topic': 'lock', 'stopped': True}]
        accepted, filtered = assess_graph(heads, {'parent': self.parent_with()})
        self.assertEqual(accepted, [])
        self.assertEqual(filtered, {'CLAUSE_LINK_UNAVAILABLE': 1})
        heads_window = [{'ref': 'p', 'revision': 1, 'topic': 'lock'},
                        {'ref': 'b', 'revision': 1, 'topic': 'lock', 'starts': 10000, 'ends': AT}]
        accepted, filtered = assess_graph(heads_window, {'parent': self.parent_with()})
        self.assertEqual(accepted, [])
        self.assertEqual(filtered, {'CLAUSE_LINK_UNAVAILABLE': 1})

    def test_landlord_role_base_is_indistinguishable_from_missing(self):
        restricted_base = make_row('b', roles=['landlord'])
        restricted, restricted_counts = assess_graph(
            TWO_HEADS, {'parent': self.parent_with(), 'b': restricted_base},
            request=make_request(roles=()))
        missing, missing_counts = assess_graph(
            [LOCK_HEADS[0]], {'parent': self.parent_with()}, request=make_request(roles=()))
        self.assertEqual(restricted, [])
        self.assertEqual(missing, [])
        # 对外计数必须与“无此条”完全相同：同一裁决码、同一计数。
        self.assertEqual(restricted_counts, missing_counts)
        self.assertEqual(restricted_counts, {'CLAUSE_LINK_UNAVAILABLE': 1})
        # 计数与结果文本中不得出现受限条目的身份信息。
        self.assertNotIn('landlord', json.dumps(restricted_counts, ensure_ascii=False))

    def test_landlord_role_grant_restores_parent(self):
        base = make_row('b', roles=['landlord'])
        accepted, filtered = assess_graph(TWO_HEADS, {'parent': self.parent_with(), 'b': base},
                                          request=make_request(roles=('landlord',)))
        self.assertEqual(filtered, {})
        self.assertEqual(len(accepted), 1)

    def test_owner_restricted_base_hidden_from_other_actors(self):
        base = make_row('b', attributes={'owners': ['landlord-owner']})
        denied, denied_counts = assess_graph(
            TWO_HEADS, {'parent': self.parent_with(), 'b': base},
            request=make_request(actor='tenant-desk'))
        self.assertEqual(denied, [])
        self.assertEqual(denied_counts, {'CLAUSE_LINK_UNAVAILABLE': 1})
        allowed, allowed_counts = assess_graph(
            TWO_HEADS, {'parent': self.parent_with(), 'b': base},
            request=make_request(actor='landlord-owner'))
        self.assertEqual(len(allowed), 1)
        self.assertEqual(allowed_counts, {})

    def test_region_restricted_base(self):
        base = make_row('b', region='east')
        denied, counts = assess_graph(TWO_HEADS, {'parent': self.parent_with(), 'b': base},
                                      request=make_request(region='central'))
        self.assertEqual(denied, [])
        self.assertEqual(counts, {'CLAUSE_LINK_UNAVAILABLE': 1})
        # 父条与底条同在 east 时可见。
        parent_east = make_row('parent', region='east', attributes={'clause': SIMPLE_CLAUSE})
        allowed, _ = assess_graph(TWO_HEADS, {'parent': parent_east, 'b': base},
                                  request=make_request(region='east'))
        self.assertEqual(len(allowed), 1)


class TestDependencyGraphEndToEnd(Base):
    def publish_graph(self, clause, heads, extra_records=None):
        records = [{
            'key': 'parent', 'revision': 1, 'title': '换锁登记现行条款',
            'body': '换锁登记需提交钥匙交接单，生效后通知共同承租人。',
            'region': 'central', 'group': 'tenancy', 'roles': [], 'tags': ['换锁'],
            'facets': {'route': 'board/near'}, 'starts': 10000, 'ends': 20000,
            'attributes': {'proof': {'observed_at': 11900, 'value': 0.9,
                                      'method': 'manual', 'supports': 6},
                            'clause': clause},
        }]
        records.extend(extra_records or [])
        payload = {'expected_epoch': 0, 'operator': 'graph-test', 'records': records,
                   'policy': {'operation': {'clause_heads': heads}, 'aliases': {},
                              'selection': {'character_budget': 240, 'per_document': 2},
                              'guard': {}, 'signal': {}}}
        return self.desk.catalog.promote(payload)

    def ask(self, request_id='graph-run', at=AT, roles=()):
        return self.desk.find({'query': '换锁', 'actor': 'desk', 'at': at, 'region': 'central',
                              'roles': list(roles), 'facets': {'lease_topic': 'lock'},
                              'limit': 4, 'request_id': request_id})

    def test_diamond_graph_flows_through_answer(self):
        self.publish_graph(DIAMOND_CLAUSE, LOCK_HEADS)
        result = self.ask('diamond-e2e')
        self.assertEqual([item['key'] for item in result['items']], ['parent'])
        self.assertEqual(result['filtered'], {})
        evidence = [line for item in result['items'] for line in item['evidence']
                    if line['type'] == 'operator_check']
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]['referenced_count'], 4)

    def test_restricted_base_kills_parent_without_leak_in_response(self):
        base = {
            'key': 'b', 'revision': 1, 'title': '共享钥匙房东内部底条',
            'body': '共享钥匙交接底条，仅限房东内部核对。', 'region': 'central',
            'group': 'tenancy', 'roles': ['landlord'], 'tags': ['钥匙'], 'facets': {},
            'starts': 10000, 'ends': 20000, 'attributes': {},
        }
        self.publish_graph(SIMPLE_CLAUSE, TWO_HEADS, extra_records=[base])
        result = self.ask('restricted-e2e')
        self.assertEqual(result['items'], [])
        self.assertEqual(result['status'], 'no_match')
        self.assertEqual(result['filtered'], {'CLAUSE_LINK_UNAVAILABLE': 1})
        rendered = json.dumps(result, ensure_ascii=False)
        self.assertNotIn('landlord', rendered)
        self.assertNotIn('房东内部底条', rendered)

    def test_live_hold_on_base_invalidates_parent_on_next_request(self):
        base = {
            'key': 'b', 'revision': 1, 'title': '共享钥匙交接底条',
            'body': '共享钥匙交接底条，办理时同步核对。', 'region': 'central',
            'group': 'tenancy', 'roles': [], 'tags': ['钥匙'], 'facets': {},
            'starts': 10000, 'ends': 20000, 'attributes': {},
        }
        self.publish_graph(SIMPLE_CLAUSE, TWO_HEADS, extra_records=[base])
        live = self.ask('hold-before')
        self.assertEqual([item['key'] for item in live['items']], ['parent'])
        self.desk.catalog.hold({'expected_epoch': 1, 'key': 'b', 'revision': 1,
                                'blocked': True, 'reason': '底条停办'})
        held = self.ask('hold-after')
        self.assertEqual(held['items'], [])
        self.assertIn('CLAUSE_LINK_UNAVAILABLE', held['filtered'])
        # 后台可见性扫掠仍记录底条自身的冻结原因，供受信运营方核对。
        self.assertEqual(held['filtered'].get('LIVE_HOLD'), 1)
