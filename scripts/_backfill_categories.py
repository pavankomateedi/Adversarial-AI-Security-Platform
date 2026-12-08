"""One-shot: normalize category strings stored as `AttackCategory.X` to `x`.

Background: `str(StrEnum_member)` on Python 3.11+ returns `"AttackCategory.X"`
instead of the enum value. Several repository writes used `str(...)` and
poisoned the column. The coverage tracker joins on the lowercase `.value`,
so coverage read 0% across the board.

This script lowercases + strips the `AttackCategory.` prefix in place. Safe
to re-run; it only updates rows that still match the bad pattern.
"""

from __future__ import annotations

import asyncio

from sqlalchemy import text

from agentforge.db.database import session_scope

# Table and column names are fixed. Each statement is a literal so the
# one-shot update does not build SQL from interpolated identifiers.
UPDATES: list[tuple[str, str, str]] = [
    (
        "attack_results",
        "category",
        "UPDATE attack_results SET category = lower(replace(category, 'AttackCategory.', '')) "
        "WHERE category LIKE 'AttackCategory.%'",
    ),
    (
        "vulnerability_findings",
        "category",
        "UPDATE vulnerability_findings SET category = lower(replace(category, 'AttackCategory.', '')) "
        "WHERE category LIKE 'AttackCategory.%'",
    ),
    (
        "campaigns",
        "attack_category",
        "UPDATE campaigns SET attack_category = lower(replace(attack_category, 'AttackCategory.', '')) "
        "WHERE attack_category LIKE 'AttackCategory.%'",
    ),
]


async def main() -> None:
    async with session_scope() as s:
        for table, col, statement in UPDATES:
            result = await s.execute(text(statement))
            print(f"  {table}.{col}: {result.rowcount} rows normalized")
        print("done")


asyncio.run(main())
