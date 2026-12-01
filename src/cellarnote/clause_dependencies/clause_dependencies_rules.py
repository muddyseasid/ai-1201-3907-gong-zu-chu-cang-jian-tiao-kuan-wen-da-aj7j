from dataclasses import dataclass, field
from typing import Mapping

from ..model import ContractError, identifier, integer, mapping, sequence, strings
from ..tenant_access.audience import compile_rules as compile_audience_rules, evaluate as audience_evaluate
from ..tenant_access.contracts import Window, has_role, region_visible
from .contracts import ClauseVersion, ItemAssessment


# 链接裁决码。权限受限的底条与“注册表/目录中根本没有该条”走同一个码，
# 使对外 filtered 计数无法区分受限底条是否存在。
LINK_UNAVAILABLE = 'CLAUSE_LINK_UNAVAILABLE'
CYCLE_LINK = 'REPEATED_CLAUSE_LINK'
LINK_LIMIT = 'CLAUSE_LINK_LIMIT'

MAX_DISTINCT_CLAUSES = 20
MAX_EDGES_PER_CLAUSE = 10


@dataclass(frozen=True)
class DependencyState:
    """一次裁决可见的目录实际状态：现行行、实时冻结、删除墓碑与观众规则。"""

    rows: Mapping = field(default_factory=dict)
    holds: Mapping = field(default_factory=dict)
    stamps: Mapping = field(default_factory=dict)
    guard_rules: Mapping = field(default_factory=dict)

    @classmethod
    def for_snapshot(cls, snapshot, guard_rules=None):
        rows = getattr(snapshot, 'rows', None)
        if rows is None and isinstance(snapshot, Mapping):
            rows = snapshot.get('rows') or {}
        holds = getattr(snapshot, 'holds', None)
        if holds is None and isinstance(snapshot, Mapping):
            holds = snapshot.get('holds') or {}
        stamps = getattr(snapshot, 'stamps', None)
        if stamps is None and isinstance(snapshot, Mapping):
            stamps = snapshot.get('stamps') or {}
        rules = guard_rules
        if rules is None:
            policy = getattr(snapshot, 'policy', None)
            if isinstance(policy, Mapping):
                rules = compile_audience_rules(mapping(policy.get('guard', {}), 'guard'))
        return cls(rows or {}, holds or {}, stamps or {}, rules or {})


def settings(raw):
    by_term = {}
    for row in sequence(raw.get('clause_heads', []), 'clause registry', 90):
        bill = mapping(row, 'clause head')
        code = identifier(bill['ref'], 'clause ref') if 'ref' in bill else ''
        if not code or code in by_term:
            raise ContractError('DUPLICATE_CLAUSE_HEAD')
        starts = integer(bill.get('starts', 0), 'clause starts')
        ends = integer(bill.get('ends', 2**53 - 1), 'clause expires')
        if starts >= ends:
            raise ContractError('BAD_CLAUSE_DATE_WINDOW')
        stopped = bill.get('stopped', bill.get('blocked', False)) is True or bill.get('status') in (
            'stopped', 'discontinued', 'retired', 'closed', '停办')
        declared_requires = tuple(mapping(item, 'linked clause')
                                  for item in sequence(bill.get('requires', []), 'clause references',
                                                        MAX_EDGES_PER_CLAUSE))
        by_term[code] = ClauseVersion(integer(bill.get('revision'), 'clause revision', 1),
                                      identifier(bill.get('topic', 'all'), 'topic'),
                                      identifier(bill.get('kind', 'standard'), 'clause class'),
                                      frozenset(strings(bill.get('required_roles', []), 'required roles')),
                                      starts, ends, stopped, declared_requires)
    return by_term


def _as_state(graph):
    if graph is None or isinstance(graph, DependencyState):
        return graph
    if hasattr(graph, 'rows'):
        return DependencyState.for_snapshot(graph)
    if isinstance(graph, Mapping):
        if 'rows' in graph or 'holds' in graph or 'stamps' in graph:
            return DependencyState(graph.get('rows') or {}, graph.get('holds') or {},
                                  graph.get('stamps') or {}, graph.get('guard_rules') or {})
        # 兼容直接传入 {ref/key: row} 的调用方。
        return DependencyState(rows=graph)
    return None


def _resolve_material(state, ref, revision):
    """把链接编码解析到目录中的实际条款行。

    优先以条款编码等于记录键（基础条按其 ref 登记）；否则在记录的
    attributes.clause.ref 声明中匹配。返回 (row, record_key)。
    """
    rows = state.rows or {}
    direct = rows.get(ref)
    if isinstance(direct, Mapping):
        if direct.get('revision') == revision:
            return direct, ref
        stale_direct = direct
    else:
        stale_direct = None
    declared = None
    declared_key = None
    for key, row in rows.items():
        clause = (row.get('attributes') or {}).get('clause')
        if isinstance(clause, Mapping) and clause.get('ref') == ref:
            if row.get('revision') == revision:
                return row, key
            if declared is None:
                declared, declared_key = row, key
    if stale_direct is not None:
        return stale_direct, ref
    if declared is not None:
        return declared, declared_key
    return None, None


def _actual_link_reason(state, ref, revision, request):
    """核对基础条在当前请求下的实际可见状态。

    所有不可用情形（删除/停办、过期、区域/角色/观众受限、修订不一致）
    都归一为 CLAUSE_LINK_UNAVAILABLE：受限底条与不存在的底条对外不可区分。
    """
    stamps = state.stamps or {}
    rows = state.rows or {}
    # 注册表头仍在，但内容行已被删除并留下墓碑：底条已停办。
    if ref in stamps and ref not in rows:
        return LINK_UNAVAILABLE
    row, record_key = _resolve_material(state, ref, revision)
    if row is None:
        # 没有目录实体的逻辑底条：修订与角色已由注册表闸口核对。
        return ''
    if row.get('revision') != revision:
        return LINK_UNAVAILABLE
    if not region_visible(row, request) or not has_role(row, request):
        return LINK_UNAVAILABLE
    try:
        audience_reason = audience_evaluate(row, request, state.guard_rules)
    except ContractError:
        audience_reason = 'AUDIENCE_DENIED'
    if audience_reason in ('AUDIENCE_DENIED', 'UNVERIFIED_DISCLOSURE'):
        return LINK_UNAVAILABLE
    hold = (state.holds or {}).get(record_key)
    if isinstance(hold, Mapping) and hold.get('blocked') is True:
        return LINK_UNAVAILABLE
    if not Window(row['starts'], row['ends']).includes(request.at):
        return LINK_UNAVAILABLE
    return ''


def chain(first, bindings, request, graph=None, inspect_node=None):
    """沿 requires 逐层追查引用图。

    三态遍历：gray 表示位于当前 DFS 路径上（再次遇到即真环路，拒绝）；
    black 表示子图已完整核对（经另一分支再次到达是菱形共享引用，直接通过）。
    返回 (ok, reason, distinct_count)，与旧签名一致。
    """
    state = _as_state(graph)
    color = {}  # (ref, revision) -> 1=当前路径上, 2=已完成
    distinct = 0

    def visit(link):
        nonlocal distinct
        key = identifier(link.get('ref'), 'referenced clause')
        revision = integer(link.get('revision'), 'referenced revision', 1)
        stamp = (key, revision)
        marked = color.get(stamp)
        if marked == 1:
            return CYCLE_LINK
        if marked == 2:
            # 菱形的共享节点：其整个子图已按同一请求核对通过。
            return None
        color[stamp] = 1
        distinct += 1
        if distinct > MAX_DISTINCT_CLAUSES:
            return LINK_LIMIT
        dependency = bindings.get(key)
        if dependency is None or revision != dependency.active or not dependency.needed.issubset(request.roles):
            return LINK_UNAVAILABLE
        if getattr(dependency, 'stopped', False) or not (
                dependency.starts <= request.at < dependency.ends):
            return LINK_UNAVAILABLE
        if inspect_node is not None:
            reason = inspect_node(key, revision, link)
            if reason:
                return reason
        elif state is not None:
            reason = _actual_link_reason(state, key, revision, request)
            if reason:
                return reason
        edges = list(sequence(link.get('requires', []), 'clause references', MAX_EDGES_PER_CLAUSE))
        edges.extend(getattr(dependency, 'requires', ()) or ())
        for item in edges:
            child = mapping(item, 'linked clause')
            reason = visit(child)
            if reason is not None:
                return reason
        color[stamp] = 2
        return None

    failure = visit(first)
    if failure is not None:
        return False, failure, 0
    return True, '', distinct


def reference_window(header, request):
    valid = mapping(header.get('offices', {}), 'counter availability')
    offices = valid.get(request.region, valid.get('all'))
    if offices is None:
        return True
    multiple = sequence(offices, 'filing windows', 30)
    checked = []
    for option in multiple:
        raw = mapping(option, 'filing window')
        begin = integer(raw.get('starts'), 'clause starts')
        stop = integer(raw.get('ends'), 'clause expires')
        if begin >= stop:
            raise ContractError('BAD_CLAUSE_FILING_DATES')
        if begin <= request.at < stop:
            checked.append(identifier(raw.get('desk'), 'service desk'))
    return tuple(sorted(set(checked)))


def applies_to_account(declaration, request):
    parties = declaration.get('account_parties')
    if parties is None:
        return True
    if request.actor in strings(parties, 'registered parties', 35):
        return True
    permits = sequence(declaration.get('delegates', []), 'clause representatives', 20)
    for permit in permits:
        holder = mapping(permit, 'representative')
        if holder.get('account') != request.actor:
            continue
        ends = integer(holder.get('valid_until'), 'representation expiry')
        badge = holder.get('accepted_role')
        if ends > request.at and badge in request.roles:
            return True
    return False


def emergency_exceptions(memo, request):
    exceptions = sequence(memo.get('temporary_stops', []), 'administrative pauses', 30)
    for emergency in exceptions:
        event = mapping(emergency, 'pause')
        still_live = integer(event.get('until'), 'pause expiry') > request.at
        granted = set(strings(event.get('exempt', []), 'permitted identities'))
        if still_live and request.region == event.get('region') and request.actor not in granted:
            return True
    return False


def check(row, request, policy, lane=None, graph=None):
    attrs = row['attributes']
    source = attrs.get('clause')
    if source is None:
        return ItemAssessment(details={'support': 'standalone_clause'})
    memo = mapping(source, 'clause source')
    if not applies_to_account(memo, request):
        return ItemAssessment.refuse(LINK_UNAVAILABLE)
    if emergency_exceptions(memo, request):
        return ItemAssessment.refuse(LINK_UNAVAILABLE)
    desks = reference_window(memo, request)
    if not desks:
        return ItemAssessment.refuse('CLAUSE_FILING_WINDOW_CLOSED')
    ref = identifier(memo.get('ref'), 'clause reference')
    declaration = policy.get(ref)
    if declaration is None or declaration.active != row['revision']:
        return ItemAssessment.refuse(LINK_UNAVAILABLE)
    topic = request.facets.get('lease_topic')
    if topic and declaration.topic not in (topic, 'all'):
        return ItemAssessment.refuse('CLAUSE_TOPIC_DIFFERS')
    root = dict(memo)
    root['revision'] = row['revision']
    valid, reason, chain_size = chain(root, policy, request, graph=graph)
    if not valid:
        return ItemAssessment.refuse(reason)
    authority = {'amendment': 1.16, 'standard': 1.0, 'guidance': .83}.get(declaration.document_class, .85)
    return ItemAssessment(authority, {'support': 'version_checked', 'referenced_count': chain_size,
                                     'clause_kind': declaration.document_class, 'filing_desks': list(desks) if isinstance(desks, tuple) else []})
