from flask import g, has_request_context
from db.base import db
from models import AuditEvent
from models.healthcare import identifier


def audit(action, resource_type=None, resource_id=None, outcome="allowed", actor_id=None):
    if has_request_context():
        actor_id = actor_id or getattr(getattr(g, "user", None), "id", None)
        request_id = g.request_id
    else:
        request_id = identifier()
    db.session.add(AuditEvent(actor_id=actor_id, action=action, resource_type=resource_type,
                              resource_id=str(resource_id) if resource_id else None,
                              outcome=outcome, request_id=request_id))
