import re
from collections import Counter

def split_words(text):
    words = re.findall(r'\w+', text)
    pairs = [words[i] + "_" + words[i+1] for i in range(len(words)-1)]
    return pairs + words

class SemanticClassifier:
    def __init__(self, smoothing=1.0):
        self.smoothing = smoothing
        self.counts = {0: Counter(), 1: Counter()}
        self.totals = {0: 0, 1: 0}
        self.docs = {0: 0, 1: 0}
        self.vocab = set()