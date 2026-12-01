import json
import math
from flask import abort, current_app
from db.base import db
from models import Assessment
from models.healthcare import identifier
from crypto.aead import canonical
from stroke_model import calc, MODEL_VERSION
from services.audit_service import audit


NUMERIC = {"age": (1, 120), "weight": (1, 500), "height": (30, 250), "glucose": (20, 1000)}
CHOICES = {
    "gender": {"Male", "Female", "Other"}, "ever_married": {"Yes", "No"},
    "work_type": {"Private", "Self-employed", "Govt_job", "children", "Never_worked"},
    "residence": {"Urban", "Rural"},
    "smoking": {"never smoked", "formerly smoked", "smokes", "Unknown"},
}


def validate(data):
    clean = {}
    name = data.get("name")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 120:
        abort(400, "Name must contain 1 to 120 characters")
    clean["name"] = name.strip()
    for key, (low, high) in NUMERIC.items():
        try:
            if isinstance(data.get(key), bool):
                raise ValueError()
            value = float(data[key])
            if not math.isfinite(value) or not low <= value <= high:
                raise ValueError()
        except (ValueError, TypeError, KeyError):
            abort(400, f"Invalid {key}; expected {low} to {high}")
        clean[key] = value
    for key, choices in CHOICES.items():
        if not isinstance(data.get(key), str) or data[key] not in choices:
            abort(400, f"Invalid {key}")
        clean[key] = data[key]
    for key in ("hypertension", "heart_disease"):
        if str(data.get(key)) not in {"0", "1"}:
            abort(400, f"Invalid {key}")
        clean[key] = int(data[key])
    return clean


def calculate(data):
    prob, level, bmi, bins, contrib = calc(data)
    return dict(prob=prob, level=level, bmi=bmi, bins=bins, contrib=contrib)


def create_assessment(patient, data):
    clean = validate(data)
    snapshot = dict(inputs=clean, result=calculate(clean))
    item = Assessment(id=identifier(), patient_id=patient.id, model_version=MODEL_VERSION)
    item.envelope = current_app.extensions["cipher"].encrypt(
        canonical(snapshot), item.id, patient.id, "assessment")
    db.session.add(item)
    audit("assessment.created", "assessment", item.id)
    db.session.commit()
    return item


def read_snapshot(item):
    return json.loads(current_app.extensions["cipher"].decrypt(
        item.envelope, item.id, item.patient_id, "assessment"))
