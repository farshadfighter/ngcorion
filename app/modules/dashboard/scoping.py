"""Reading a dashboard through a limited operator's asset scope.

A limited operator lands on the same dashboard pages as everyone else, but every
figure must count only the assets granted to them: a count of the whole estate
would tell them exactly what the scope is meant to hide. The dashboards mix ORM
queries and raw SQL, so both forms live here.

`None` from ids_for means "no limit" - every account that existed before
delegation, and every administrator - and each helper then returns the query or
SQL unchanged.
"""
from typing import Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.modules.asset_scope.enforcement import scoped_asset_ids


def ids_for(db: Session, user) -> Optional[List[int]]:
    return scoped_asset_ids(db, user)


def filtered(query, column, ids: Optional[List[int]]):
    """An ORM query restricted to the given asset ids."""
    return query if ids is None else query.filter(column.in_(ids))


def sql_condition(column: str, ids: Optional[List[int]]) -> Tuple[str, Dict]:
    """A raw-SQL condition (to append after WHERE) and the parameter it needs."""
    if ids is None:
        return "", {}
    if not ids:
        # No asset is in scope, so nothing can match. Explicit FALSE avoids binding an
        # empty array, which a raw text() parameter cannot type reliably.
        return " AND FALSE", {}
    return f" AND {column} = ANY(CAST(:scope_ids AS integer[]))", {"scope_ids": list(ids)}
