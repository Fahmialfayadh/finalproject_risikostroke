import io
from reportlab.pdfgen import canvas

INPUTS = dict(name="Patient Sensitive Name", age=48, weight=75, height=170, glucose=120,
              gender="Male", ever_married="Yes", work_type="Private", residence="Urban",
              smoking="never smoked", hypertension=0, heart_disease=0)


def as_user(client, user_id):
    with client.session_transaction() as session:
        session.clear()
        session.update(user_id=user_id, csrf_token="test-csrf")


def post(client, url, payload=None, *, data=None):
    token = client.get("/auth/csrf").get_json()["csrf_token"]
    if data is not None:
        return client.post(url, data=data, headers={"X-CSRF-Token": token, "Accept": "application/json"})
    return client.post(url, json=payload if payload is not None else {}, headers={"X-CSRF-Token": token})


def assessment(client, **values):
    response = post(client, "/assessments", dict(INPUTS, **values))
    assert response.status_code == 201, response.data
    return response.get_json()


def sample_pdf():
    output = io.BytesIO()
    pdf = canvas.Canvas(output)
    pdf.drawString(72, 720, "Supplemental document")
    pdf.save()
    return output.getvalue()
