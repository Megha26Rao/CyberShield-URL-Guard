"""
CyberShield URL Guard - Flask Backend
Phishing detection and awareness mapping API
"""

import os
from flask import Flask, request, jsonify
from flask_cors import CORS
from url_analyzer import analyze_url_heuristic
from awareness_mapper import get_educational_content

app = Flask(__name__)
CORS(app, origins="*", allow_headers=["Content-Type"])


@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json() or {}
    url = data.get("url", "").strip()
    page_url = data.get("page_url", "")

    if not url:
        return jsonify({"error": "URL required"}), 400

    try:
        result = analyze_url_heuristic(url, page_url)
        education = get_educational_content(result)
        result["education"] = education
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e), "level": "caution", "score": 50}), 500


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "cybershield"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
