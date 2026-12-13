import math
import re
from collections import Counter
import json

def split_words(text):
    words = re.findall(r'\w+', text.lower())
    pairs = [words[i] + "_" + words[i+1] for i in range(len(words)-1)]
    return pairs + words

class SemanticClassifier:
    def __init__(self, smoothing=1.0):
        self.smoothing = smoothing
        self.counts = {0: Counter(), 1: Counter()}
        self.totals = {0: 0, 1: 0}
        self.docs = {0: 0, 1: 0}
        self.vocab = set()

    def train(self, texts, labels):
        for text, label in zip(texts, labels):
            tokens = split_words(text)
            self.counts[label].update(tokens)
            self.totals[label] += len(tokens)
            self.docs[label] += 1
            self.vocab.update(tokens)

    def predict_proba(self, text):
        if self.docs[0] == 0 or self.docs[1] == 0:
            raise RuntimeError('Err')

        tokens = [t for t in split_words(text) if t in self.vocab]
        if not tokens:
            return 0

        v = len(self.vocab)

        log_prob_attack = math.log(self.docs[1] / (self.docs[0] + self.docs[1]))
        log_prob_safe = math.log(self.docs[0] / (self.docs[0] + self.docs[1]))

        for t in tokens:
            log_prob_attack += math.log((self.counts[1][t] + self.smoothing) / (self.totals[1] + self.smoothing * v))
            log_prob_safe += math.log((self.counts[0][t] + self.smoothing) / (self.totals[0] + self.smoothing * v))

        diff = (log_prob_attack - log_prob_safe) / len(tokens) * 3
        diff = max(-30, min(diff, 30))
        return 1/(1+math.exp(-diff))

    def save(self, path):
        data = {"smoothing": self.smoothing, "counts": {str(k): dict(v) for k, v in self.counts.items()},
                "totals": self.totals, "docs": self.docs}

        with open(path, 'w', encoding="utf-8") as f:
            json.dump(data, f)

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)

        model = cls(data["smoothing"])
        for k, v in data["counts"].items():
            model.counts[int(k)] = Counter(v)
            model.vocab.update(v)

        model.totals = {int(k): v for k, v in data["totals"].items()}
        model.docs = {int(k): v for k, v in data["docs"].items()}

        return model