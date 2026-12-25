
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, jsonify, send_file
)
import os
import io
import json
import math
import random
import joblib
import pandas as pd
from datetime import datetime
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0
app.secret_key = os.environ.get(
    "SECRET_KEY", "demo-ddos-project-key-change-me"
)

MODEL_PATH = os.path.join("models", "ddos_model.pkl")
HISTORY_PATH = os.path.join("reports", "history.json")

ALLOWED_EXTENSIONS = {"csv"}
MAX_CONTENT_LENGTH = 5 * 1024 * 1024
MAX_CSV_ROWS = 1000

FEATURES = [
    "packets_per_second",
    "bytes_per_second",
    "flow_duration",
    "unique_sources",
    "syn_ratio"
]

app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

os.makedirs("models", exist_ok=True)
os.makedirs("reports", exist_ok=True)


def load_model():
    if not os.path.exists(MODEL_PATH):
        from train_model import train_and_save
        train_and_save()
    return joblib.load(MODEL_PATH)


model = load_model()


def read_history():
    if not os.path.exists(HISTORY_PATH):
        return []

    try:
        with open(HISTORY_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return []


def save_history(items):
    with open(HISTORY_PATH, "w", encoding="utf-8") as f:
        json.dump(items[:50], f, indent=2)


def valid_features(values):
    if any(not math.isfinite(v) or v < 0 for v in values):
        return False

    if values[4] > 1:
        return False

    return True


def classify(values):
    prediction = model.predict([values])[0]
    probabilities = model.predict_proba([values])[0]

    confidence = max(probabilities) * 100
    label = (
        "Potential DDoS"
        if int(prediction) == 1
        else "Normal Traffic"
    )

    return label, round(float(confidence), 1)


def login_required():
    return "user" in session


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if username == "admin" and password == "admin123":
            session["user"] = username
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.")

    return render_template("login.html")


@app.route("/dashboard")
def dashboard():
    if not login_required():
        return redirect(url_for("login"))

    history = read_history()

    total = len(history)
    ddos_count = sum(
        1 for item in history
        if item["prediction"] == "Potential DDoS"
    )
    normal_count = total - ddos_count

    csv_summary = session.get("csv_summary")

    return render_template(
        "dashboard.html",
        history=history[:8],
        total=total,
        ddos_count=ddos_count,
        normal_count=normal_count,
        csv_summary=csv_summary
    )


@app.route("/predict", methods=["POST"])
def predict():
    if not login_required():
        return redirect(url_for("login"))

    try:
        values = [
            float(request.form[name])
            for name in FEATURES
        ]

        if not valid_features(values):
            raise ValueError(
                "Values must be non-negative. SYN ratio must be 0 to 1."
            )

        label, confidence = classify(values)

        history = read_history()
        history.insert(0, {
            "time": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
            "prediction": label,
            "confidence": confidence,
            "pps": values[0]
        })

        save_history(history)

        flash(
            f"Prediction: {label} | "
            f"Model confidence: {confidence:.1f}%"
        )

    except (ValueError, KeyError, TypeError):
        flash("Please enter valid traffic values.")

    return redirect(url_for("dashboard"))


# MODULE 1: CSV DATASET UPLOAD AND ANALYSIS

@app.route("/upload_csv", methods=["POST"])
def upload_csv():
    if not login_required():
        return redirect(url_for("login"))

    uploaded_file = request.files.get("csv_file")

    if not uploaded_file or uploaded_file.filename == "":
        flash("Please select a CSV file.")
        return redirect(url_for("dashboard"))

    filename = secure_filename(uploaded_file.filename)

    if not filename.lower().endswith(".csv"):
        flash("Only CSV files are allowed.")
        return redirect(url_for("dashboard"))

    try:
        df = pd.read_csv(uploaded_file, nrows=MAX_CSV_ROWS + 1)

        missing = [column for column in FEATURES if column not in df.columns]

        if missing:
            flash(
                "CSV is missing required columns: "
                + ", ".join(missing)
            )
            return redirect(url_for("dashboard"))

        if len(df) > MAX_CSV_ROWS:
            flash("CSV can contain a maximum of 1000 rows.")
            return redirect(url_for("dashboard"))

        if df.empty:
            flash("The CSV file has no data rows.")
            return redirect(url_for("dashboard"))

        data = df[FEATURES].apply(pd.to_numeric, errors="coerce")

        if data.isnull().any().any():
            flash("CSV contains missing or invalid numeric values.")
            return redirect(url_for("dashboard"))

        if not all(
            valid_features(row)
            for row in data.values.tolist()
        ):
            flash("CSV contains invalid traffic values.")
            return redirect(url_for("dashboard"))

        predictions = model.predict(data.values)
        ddos_total = int(sum(int(p) == 1 for p in predictions))
        normal_total = len(predictions) - ddos_total

        summary = {
            "filename": filename,
            "rows": len(data),
            "normal": normal_total,
            "ddos": ddos_total,
            "average_pps": round(
                float(data["packets_per_second"].mean()), 2
            ),
            "uploaded_at": datetime.now().strftime(
                "%d-%m-%Y %H:%M:%S"
            )
        }

        session["csv_summary"] = summary

        flash("CSV dataset successfully analysed.")

    except Exception:
        flash("Unable to analyse this CSV. Please check its format.")

    return redirect(url_for("dashboard"))


# MODULE 2: PDF REPORT GENERATION

@app.route("/download_report")
def download_report():
    if not login_required():
        return redirect(url_for("login"))

    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        )
        from reportlab.lib.styles import getSampleStyleSheet

        buffer = io.BytesIO()

        document = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=40,
            leftMargin=40,
            topMargin=45,
            bottomMargin=40
        )

        styles = getSampleStyleSheet()
        elements = []

        history = read_history()
        csv_summary = session.get("csv_summary")

        elements.append(
            Paragraph("DDoS Guard - Security Report", styles["Title"])
        )
        elements.append(Spacer(1, 12))

        elements.append(
            Paragraph(
                "Academic demonstration report - "
                + datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
                styles["Normal"]
            )
        )
        elements.append(Spacer(1, 18))

        total = len(history)
        ddos = sum(
            1 for item in history
            if item["prediction"] == "Potential DDoS"
        )

        summary_data = [
            ["Metric", "Value"],
            ["Total saved predictions", str(total)],
            ["Normal traffic classifications", str(total - ddos)],
            ["Potential DDoS classifications", str(ddos)]
        ]

        table = Table(summary_data, colWidths=[260, 180])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263858")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("PADDING", (0, 0), (-1, -1), 8)
        ]))

        elements.append(table)
        elements.append(Spacer(1, 18))

        if csv_summary:
            elements.append(
                Paragraph("Latest CSV Analysis", styles["Heading2"])
            )

            csv_data = [
                ["CSV Metric", "Value"],
                ["Filename", csv_summary["filename"]],
                ["Rows analysed", str(csv_summary["rows"])],
                ["Normal", str(csv_summary["normal"])],
                ["Potential DDoS", str(csv_summary["ddos"])],
                ["Average packets/sec", str(csv_summary["average_pps"])]
            ]

            csv_table = Table(csv_data, colWidths=[260, 180])
            csv_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263858")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
                ("PADDING", (0, 0), (-1, -1), 8)
            ]))

            elements.append(csv_table)
            elements.append(Spacer(1, 18))

        elements.append(
            Paragraph("Recent Predictions", styles["Heading2"])
        )

        history_data = [
            ["Time", "Classification", "Confidence", "Packets/sec"]
        ]

        for item in history[:15]:
            history_data.append([
                item.get("time", ""),
                item.get("prediction", ""),
                str(item.get("confidence", "")) + "%",
                str(item.get("pps", ""))
            ])

        history_table = Table(
            history_data,
            colWidths=[145, 130, 85, 90]
        )
        history_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263858")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 6)
        ]))

        elements.append(history_table)
        elements.append(Spacer(1, 15))

        elements.append(
            Paragraph(
                "Disclaimer: This project uses a synthetic training dataset. "
                "Its predictions are educational demonstrations and are "
                "not validated real-world security alerts.",
                styles["Italic"]
            )
        )

        document.build(elements)
        buffer.seek(0)

        return send_file(
            buffer,
            as_attachment=True,
            download_name="DDoS_Guard_Report.pdf",
            mimetype="application/pdf"
        )

    except ImportError:
        flash("PDF library is missing. Install reportlab first.")
        return redirect(url_for("dashboard"))


# MODULE 3: SIMULATED LIVE TRAFFIC MONITORING

@app.route("/live_data")
def live_data():
    if not login_required():
        return jsonify({"error": "Login required"}), 401

    packets = random.randint(100, 1500)
    bytes_rate = random.randint(10000, 500000)
    sources = random.randint(5, 100)

    status = "Normal"
    if packets > 1200 or sources > 85:
        status = "Review"

    return jsonify({
        "time": datetime.now().strftime("%H:%M:%S"),
        "packets_per_second": packets,
        "bytes_per_second": bytes_rate,
        "unique_sources": sources,
        "status": status
    })


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
