from functools import wraps
from flask import abort, g
from sqlalchemy import select
from db.base import db
from models import Assessment, Document, Report, AccessGrant, GrantResource
from models.healthcare import now


RESOURCE_MODELS = {"assessment": Assessment, "document": Document, "report": Report}


def require_role(*roles):
    def decorate(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            if not g.user:
                abort(401)
            if g.user.role not in roles:
                abort(403)
            if g.user.role == "doctor" and g.user.verification_status != "verified":
                abort(403)
            return function(*args, **kwargs)
        return wrapped
    return decorate


def resource(kind, resource_id):
    model = RESOURCE_MODELS.get(kind)
    if model is None:
        abort(400, "Unknown resource type")
    item = db.session.get(model, resource_id)
    if item is None:
        abort(404)
    return item


def grant_query(actor, kind, item, download=False):
    timestamp = now()
    query = select(AccessGrant).join(GrantResource).where(
        AccessGrant.patient_id == item.patient_id, AccessGrant.doctor_id == actor.id,
        AccessGrant.revoked_at.is_(None), AccessGrant.starts_at <= timestamp,
        AccessGrant.expires_at > timestamp, GrantResource.resource_type == kind,
        GrantResource.resource_id == item.id, GrantResource.resource_version == item.version)
    if download:
        query = query.where(AccessGrant.allow_download.is_(True))
    return query


def authorized(actor, kind, item, download=False):
    if not actor or actor.account_status != "active":
        return False
    if actor.role == "patient" and item.patient_id == actor.id:
        return True
    if actor.role != "doctor" or actor.verification_status != "verified":
        return False
    return db.session.execute(grant_query(actor, kind, item, download)).scalars().first() is not None


def authorize(kind, resource_id, download=False):
    if not g.user:
        abort(401)
    item = resource(kind, resource_id)
    if not authorized(g.user, kind, item, download):
        abort(404)
    return item
