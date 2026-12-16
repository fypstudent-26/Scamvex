"""Organizations: registration, domain verification, member lists, organization sign-in."""

from flask import g

from db.database import get_session_factory

from .routes import bp


def init_orgs(app) -> None:
    app.register_blueprint(bp)

    @app.context_processor
    def _org_context():
        user = g.get("user")
        if user is None or user.is_admin:
            return {"is_org_member": False}
        from .service import membership_of
        membership, _ = membership_of(get_session_factory()(), user)
        return {"is_org_member": membership is not None and membership.status == "active"}
