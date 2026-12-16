import pytest

from dbcloak.exceptions import SQLGuardError
from dbcloak.policy import Policy
from dbcloak.transforms import drop, keep, scrub_text, token

RULES = {"id": keep(), "email": token("email"), "bio": scrub_text(), "ssn": drop()}


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, email, bio, COUNT(*) FROM users GROUP BY id, email, bio",
        "WITH c AS (SELECT id AS x FROM users) SELECT c.x FROM c",
        "SELECT q.x FROM (SELECT id AS x FROM users) q",
        "SELECT id FROM users UNION SELECT id FROM users",
        "SELECT id FROM users ORDER BY id",
        "SELECT id AS output FROM users ORDER BY output",
        "SELECT id FROM users WHERE EXISTS (SELECT 1 FROM users u WHERE u.id = users.id)",
        "(SELECT id FROM users)",
    ],
)
def test_allowed(sql):
    Policy({"users": RULES}).check_sql(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "",
        "SELECT (",
        "SELECT ssn FROM users",
        "SELECT ssn AS status FROM users",
        "SELECT HEX(ssn) AS x FROM users",
        "SELECT SUBSTRING(ssn, 1, 4) FROM users",
        "WITH c AS (SELECT ssn AS x FROM users) SELECT x FROM c",
        "SELECT id FROM users WHERE ssn = '123'",
        "SELECT id FROM users ORDER BY ssn",
        "SELECT id FROM users GROUP BY id HAVING COUNT(ssn) > 0",
        "SELECT u.id FROM users u JOIN other o USING (ssn)",
        "SELECT id FROM (SELECT id FROM users WHERE ssn IS NULL) q",
        "SELECT * FROM users",
        "SELECT u.* FROM users u",
        "SELECT id FROM users; DROP TABLE users",
        "DELETE FROM users",
        "UPDATE users SET id = 2",
        "INSERT INTO users (id) VALUES (2)",
        "DROP TABLE users",
        "SELECT id INTO copied FROM users",
        "SELECT id FROM unknown_table",
        "SELECT unknown_column FROM users",
        "SELECT u.unknown_column FROM users u",
        "SELECT id FROM users u WHERE EXISTS (SELECT u.ssn)",
        "SELECT ssn FROM users JOIN other ON users.id = other.id",
    ],
)
def test_rejected(sql):
    policy = Policy({"users": RULES, "other": {"id": keep(), "ssn": keep()}})
    with pytest.raises(SQLGuardError):
        policy.check_sql(sql)


@pytest.mark.parametrize(
    ("dialect", "sql"),
    [
        ("postgres", 'SELECT "ID" FROM "USERS"'),
        ("tsql", "SELECT [ID] FROM [USERS]"),
        ("sqlite", "SELECT `ID` FROM `USERS`"),
    ],
)
def test_model_and_dialect(dialect, sql):
    class User:
        __tablename__ = "users"

    Policy({User: RULES}).check_sql(sql, dialect=dialect)


def test_allow_star():
    Policy({"safe": {"id": keep()}}, unmapped="drop").check_sql(
        "SELECT s.* FROM safe s", allow_star=True
    )
    with pytest.raises(SQLGuardError):
        Policy({"users": RULES}, unmapped="drop").check_sql("SELECT * FROM users", allow_star=True)
    with pytest.raises(SQLGuardError):
        Policy({"safe": {"id": keep()}}).check_sql("SELECT * FROM safe", allow_star=True)


def test_write_opt_out_checks_columns():
    policy = Policy({"users": RULES})
    policy.check_sql("UPDATE users SET id = 2", read_only=False)
    policy.check_sql("INSERT INTO users (id) VALUES (2)", read_only=False)
    with pytest.raises(SQLGuardError):
        policy.check_sql("INSERT INTO users (ssn) VALUES (2)", read_only=False)
    with pytest.raises(SQLGuardError):
        policy.check_sql("UPDATE users SET id = ssn", read_only=False)
