from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True)
class ItemAssessment:
    multiplier: float = 1.0
    details: Mapping | None = None
    denial: str = ''

    @classmethod
    def refuse(cls, reason):
        return cls(0, None, reason)


@dataclass(frozen=True)
class ClauseVersion:
    active: int
    topic: str
    document_class: str
    needed: frozenset
    # 注册表声明的底条运行状态（可选）：有效区间与停办标记。
    starts: int = 0
    ends: int = 2**53 - 1
    stopped: bool = False
    # 注册表侧声明的次级引用，与链接内嵌 requires 合并后参与图遍历。
    requires: tuple = ()
