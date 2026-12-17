"""Central model registry for Alembic autogenerate discovery.

Import all SQLAlchemy ORM model modules here so `Base.metadata` is populated
before Alembic inspects schemas.
"""

from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.users import models as _users_models  # noqa: F401
