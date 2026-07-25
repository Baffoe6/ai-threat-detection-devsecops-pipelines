"""
Flask REST API and minimal dashboard for real-time threat scoring.

Endpoints:
    GET  /           — Service info
    GET  /health     — Health check
    POST /predict    — Score a pipeline event
    GET  /metrics    — Latest evaluation results

Paper relevance: Section III — System Architecture (inference layer).
"""

import json
import logging
import sys
from pathlib import Path

from flask import Flask, jsonify, request

sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import FEATURE_COLUMNS, RESULTS_DIR
from detector import ThreatDetector

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
detector = ThreatDetector()


def _load_models() -> None:
    try:
        detector.load()
        logger.info("Pre-trained models loaded successfully.")
    except FileNotFoundError:
        logger.warning(
            "No saved models found. Run train_evaluate.py before starting the API."
        )


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "models_loaded": detector._fitted})


@app.route("/", methods=["GET"])
def index():
    return jsonify(
        {
            "service": "AI-Driven Threat Detection — DevSecOps Pipeline Monitor",
            "version": "0.1.0",
            "endpoints": {
                "POST /predict": "Score pipeline telemetry features",
                "GET /metrics": "View latest model evaluation metrics",
                "GET /health": "Health check",
            },
            "required_features": FEATURE_COLUMNS,
        }
    )


@app.route("/predict", methods=["POST"])
def predict():
    if not detector._fitted:
        return jsonify({"error": "Models not loaded. Run train_evaluate.py first."}), 503

    payload = request.get_json(silent=True)
    if not payload:
        return jsonify({"error": "JSON body required."}), 400

    missing = [f for f in FEATURE_COLUMNS if f not in payload]
    if missing:
        return jsonify({"error": f"Missing features: {missing}"}), 400

    model_name = payload.pop("model", "xgboost")
    if model_name not in ThreatDetector.MODEL_NAMES:
        return jsonify({"error": f"Unknown model: {model_name}"}), 400

    try:
        result = detector.predict_single(payload, model_name=model_name)
        return jsonify(result)
    except Exception as exc:
        logger.exception("Prediction failed")
        return jsonify({"error": str(exc)}), 500


@app.route("/metrics", methods=["GET"])
def metrics():
    metrics_path = RESULTS_DIR / "evaluation_metrics.json"
    if not metrics_path.exists():
        return jsonify({"error": "No evaluation results found."}), 404
    return jsonify(json.loads(metrics_path.read_text()))


if __name__ == "__main__":
    _load_models()
    app.run(host="0.0.0.0", port=5000, debug=False)
