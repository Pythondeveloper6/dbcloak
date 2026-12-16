"""Example 2: SQLAlchemy 2.0 ORM + Cross-Table Shared Tokens + CI Schema Drift Check.

Run with:
    uv run python examples/02_sqlalchemy_and_joins.py
"""

from __future__ import annotations

from sqlalchemy import ForeignKey, Integer, String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from dbcloak import Masker, Policy
from dbcloak import transforms as t


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(200))
    plan: Mapped[str] = mapped_column(String(50))


class Order(Base):
    __tablename__ = "orders"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    total_usd: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(50))


def main() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    with Session(engine) as db:
        db.add_all(
            [
                User(id=42, email="alice@example.com", password_hash="argon2$secret", plan="pro"),
                User(id=99, email="bob@example.com", password_hash="argon2$secret2", plan="free"),
                Order(id=1001, user_id=42, total_usd=950, status="overdue"),
                Order(id=1002, user_id=42, total_usd=300, status="paid"),
                Order(id=1003, user_id=99, total_usd=120, status="paid"),
            ]
        )
        db.commit()

        # Policy keyed directly by SQLAlchemy model classes
        policy = Policy(
            {
                User: {
                    "id": t.token("user"),
                    "email": t.token("email"),
                    "password_hash": t.drop(),
                    "plan": t.keep(),
                },
                Order: {
                    "id": t.token("order"),
                    "user_id": t.token("user"),  # Shared namespace preserves the join!
                    "total_usd": t.keep(),
                    "status": t.keep(),
                },
            },
            unmapped="error",
        )

        # In pytest/CI: fails immediately if a migration adds an unclassified column
        policy.validate(User, Order)

        masker = Masker(policy)
        with masker.session() as s:
            users = s.mask(db.scalars(select(User)).all(), max_rows=100)
            orders = s.mask(db.scalars(select(Order)).all(), max_rows=100)

            print("Masked Users:")
            print(users.to_markdown())
            print("\nMasked Orders (notice user_id matches users.id token!):")
            print(orders.to_markdown())

            alice_tok = users.to_dicts()[0]["id"]
            order_tok = orders.to_dicts()[0]["id"]
            llm_reply = f"User {alice_tok} has overdue order {order_tok} ($950)."
            print("\nUnmasked Reply:")
            print(s.unmask(llm_reply))


if __name__ == "__main__":
    main()
