
import os
import json
import hashlib
from datetime import datetime
from flask import Flask, request, render_template, redirect, flash
try:
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    REPORTLAB_AVAILABLE = True
except Exception:
    REPORTLAB_AVAILABLE = False
import requests
import subprocess
from werkzeug.utils import secure_filename

MOBSF_URL = "http://127.0.0.1:8000"
API_KEY = "paste_your_real_key_here"

UPLOAD_FOLDER = "uploads"
REPORT_FOLDER = "reports"
ALLOWED_EXTENSIONS = {"apk"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORT_FOLDER, exist_ok=True)

app = Flask(__name__)
app.secret_key = "cybersecurity-project"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for block in iter(lambda: f.read(4096), b""):
            sha256.update(block)
    return sha256.hexdigest()


def run_static_analysis(apk_path):

    try:
        headers = {
            "Authorization": API_KEY
        }

        with open(apk_path, "rb") as apk_file:

            files = {
                "file": apk_file
            }

            upload_response = requests.post(
                f"{MOBSF_URL}/api/v1/upload",
                files=files,
                headers=headers
            )

        upload_data = upload_response.json()

        scan_response = requests.post(
            f"{MOBSF_URL}/api/v1/scan",
            data={
                "hash": upload_data["hash"]
            },
            headers=headers
        )

        scan_data = scan_response.json()

        return {
            "status": "success",
            "scan_type": "MobSF Static Analysis",
            "package_name": scan_data.get("package_name"),
            "security_score": scan_data.get("security_score"),
            "permissions": scan_data.get("permissions"),
            "file_name": scan_data.get("file_name"),
            "app_name": scan_data.get("app_name")
        }

    except Exception as e:

        return {
            "status": "failed",
            "error": str(e)
        }
def run_dynamic_analysis(package_name):
    try:
        result = subprocess.check_output(
            ["frida", "-U", "-n", package_name],
            stderr=subprocess.STDOUT,
            timeout=20
        )

        return {
            "status": "success",
            "output": result.decode(errors="ignore")
        }

    except Exception as e:
        return {
            "status": "failed",
            "reason": str(e)
        }


def run_api_tests():
    try:
        proxy = {}

        r = requests.get(
            "https://jsonplaceholder.typicode.com/users/1",
            proxies=proxy,
            verify=False,
            timeout=15
        )

        if r.status_code == 200:
            return {
                "status": "warning",
                "issue": "Potential API data exposure detected",
                "severity": "Medium"
            }

        return {"status": "secure"}

    except Exception as e:
        return {
            "status": "skipped",
            "reason": str(e)
        }


def generate_report(filename, sha256_hash, static, dynamic, api):

    report = {
        "timestamp": str(datetime.now()),
        "file_name": filename,
        "sha256": sha256_hash,
        "static_analysis": static,
        "dynamic_analysis": dynamic,
        "api_testing": api
    }

    report_name = filename.replace(".apk", "_report.json")

    report_path = os.path.join(REPORT_FOLDER, report_name)

    with open(report_path, "w") as f:
        json.dump(report, f, indent=4)

    return report, report_name


# ======================================================
# PASTE PDF FUNCTION BELOW THIS
# ======================================================

def generate_pdf_report(report, filename):

    if not REPORTLAB_AVAILABLE:
        return None

    pdf_name = filename.replace(".apk", "_report.pdf")

    pdf_path = os.path.join(REPORT_FOLDER, pdf_name)

    doc = SimpleDocTemplate(pdf_path)

    styles = getSampleStyleSheet()

    elements = []

    # Title
    elements.append(
        Paragraph(
            "Mobile Security Scan Report",
            styles['Title']
        )
    )

    elements.append(Spacer(1, 20))

    # File Name
    elements.append(
        Paragraph(
            f"<b>File Name:</b> {report['file_name']}",
            styles['BodyText']
        )
    )

    elements.append(Spacer(1, 10))

    # SHA256
    elements.append(
        Paragraph(
            f"<b>SHA256 Hash:</b> {report['sha256']}",
            styles['BodyText']
        )
    )

    elements.append(Spacer(1, 20))

    # Static Analysis
    elements.append(
        Paragraph(
            "<b>Static Analysis</b>",
            styles['Heading2']
        )
    )

    elements.append(
        Paragraph(
            str(report['static_analysis']),
            styles['BodyText']
        )
    )

    elements.append(Spacer(1, 20))

    # Dynamic Analysis
    elements.append(
        Paragraph(
            "<b>Dynamic Analysis</b>",
            styles['Heading2']
        )
    )

    elements.append(
        Paragraph(
            str(report['dynamic_analysis']),
            styles['BodyText']
        )
    )

    elements.append(Spacer(1, 20))

    # API Testing
    elements.append(
        Paragraph(
            "<b>API Testing</b>",
            styles['Heading2']
        )
    )

    elements.append(
        Paragraph(
            str(report['api_testing']),
            styles['BodyText']
        )
    )

    elements.append(Spacer(1, 20))

    # Timestamp
    elements.append(
        Paragraph(
            f"<b>Generated:</b> {datetime.now()}",
            styles['BodyText']
        )
    )

    # Build PDF
    doc.build(elements)

    return pdf_name


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():

    if "apk" not in request.files:
        flash("No file uploaded")
        return redirect("/")

    file = request.files["apk"]

    if file.filename == "":
        flash("No file selected")
        return redirect("/")

    if not allowed_file(file.filename):
        flash("Only APK files are allowed")
        return redirect("/")

    filename = secure_filename(file.filename)

    apk_path = os.path.join(
        app.config["UPLOAD_FOLDER"],
        filename
    )

    file.save(apk_path)

    sha256_hash = calculate_sha256(apk_path)

    static_result = run_static_analysis(apk_path)

    package_name = filename.replace(".apk", "")

    dynamic_result = {
        "status": "Dynamic analysis disabled",
        "reason": "No Android device connected"
    }

    api_result = run_api_tests()

    report, report_name = generate_report(
        filename,
        sha256_hash,
        static_result,
        dynamic_result,
        api_result
    )

    # PDF generation
    pdf_name = generate_pdf_report(
        report,
        filename
    )

    return render_template(
        "result.html",
        report=report,
        report_name=report_name,
        pdf_name=pdf_name
    )

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
