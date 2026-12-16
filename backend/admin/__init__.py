"""Admin panel for ScamVex AI (users, subscriptions, plans, activity)."""

from .routes import bp


def init_admin(app) -> None:
    app.register_blueprint(bp)
