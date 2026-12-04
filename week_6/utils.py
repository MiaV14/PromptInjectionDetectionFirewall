import csv
def load_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def is_malicious(label):
    return 1 if label.strip().lower() in ("malicious", "1", "true") else 0