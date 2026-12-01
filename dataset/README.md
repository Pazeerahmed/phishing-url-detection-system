# Training dataset

A real labeled dataset is **not included**. Obtain it independently, confirm it can be used legally, and document its source. CSV columns: `url,label`, where `1` means phishing and `0` means legitimate.

Example of the *format only* (not useful as training data):

    url,label
    https://example.com,0
    http://phishing-demo.invalid/login,1

Run: `python train_model.py --data dataset/phishing.csv`

Do not label fabricated URLs as proven phishing or legitimate examples. Assess data leakage and performance on held-out data.
