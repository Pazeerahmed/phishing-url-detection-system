# Trained models

Run `python train_model.py --data dataset/phishing.csv` to generate `phishing_model.joblib`.

Never download or load arbitrary .joblib files. These pickle-based objects can execute code when loaded. Only use an artifact you trained locally and trust.
