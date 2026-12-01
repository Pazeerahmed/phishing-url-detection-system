# 🛡️ PhishGuard — Phishing URL Detection System

An educational web application for **BS 4th Semester Information Security, Project #16**, using Python, Flask, Random Forest, SQLite and PostgreSQL.

## Features

- Responsive URL scanning dashboard
- Explainable heuristic risk score when no ML model is installed
- Optional Random Forest machine-learning model trained on a labeled dataset
- User registration, login, password hashing and private scan history
- SQLite or PostgreSQL storage, CSRF protection, security headers and tests
- **Offline analysis:** URL strings are analyzed locally; websites are never visited

> **Important:** The risk score is an educational estimate, not a proof of safety or a calibrated probability. This application does not inspect webpage contents or use a real-time reputation service.

## Installation

Install Python 3.10+.

1. Clone: `git clone https://github.com/Pazeerahmed/phishing-url-detection-system.git`
2. Enter folder: `cd phishing-url-detection-system`
3. Create venv: `python -m venv .venv`
4. Activate on Windows: `.venv\Scripts\activate` or on macOS/Linux: `source .venv/bin/activate`
5. Install: `pip install -r requirements.txt`
6. Start: `python app.py`
7. Open: http://127.0.0.1:5000

For sessions that persist after restarting, set a strong random `SECRET_KEY` environment variable before launching. See `.env.example`. The environment file is not loaded automatically.

## Deploy to Vercel

See [deployment guide](DEPLOYMENT.md). Set up the PostgreSQL schema before deploying. Local SQLite remains the default when DATABASE_URL is absent.

## Train the machine learning model

Install optional ML dependencies: `pip install -r requirements-ml.txt`.

A trustworthy labeled dataset is **not bundled**. Obtain an independently labeled dataset with a `url,label` header and labels `0` for legitimate and `1` for phishing. Document its provenance and licensing. More details in `dataset/README.md`.

Run:

    python train_model.py --data dataset/phishing.csv

The script trains a Random Forest, prints holdout-set classification metrics, and saves `models/phishing_model.joblib`. Restart the app to load that trained model. Do not load untrusted .joblib files.

## Run tests

    pip install -r requirements-dev.txt
    python -m pytest -q

## Project structure

- `app.py`: Flask web server, accounts, persistence, routes
- `phishguard/features.py`: URL normalization and lexical signals
- `phishguard/detector.py`: risk analysis and optional model
- `train_model.py`: labeled-data ML training and evaluation
- `templates/`: scan page, login/register, history
- `static/style.css`: responsive frontend styles
- `tests/`: automated checks
- `dataset/`: data collection instructions
- `models/`: where the trained model is saved
- `.github/workflows/`: CI test workflow

## Limitations and security

- The app does **not** certify links as safe. False positives and false negatives can occur.
- Do not submit personal tokens, credentials or sensitive data embedded in URLs. Logged-in scans are stored in the configured database; scans without accounts are not saved.
- Login rate limiting and account lockout are not yet included.
- Intended for local student demos. Before public deployment, add HTTPS, secure cookies, production hosting, abuse limits, strong persistent secrets, monitoring, and further security testing.
- No pre-trained classifier is included, and model accuracy is not claimed.

## License

MIT.
