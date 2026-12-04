from utils import get_text_and_rule, is_malicious, load_csv, metrics
from hybrid import combine, rule_score

train_rows = load_csv("data/train.csv")
val_rows = load_csv("data/validation_set.csv")

train_texts = [get_text_and_rule(r)[0] for r in train_rows]
train_labels = [is_malicious(r["label"]) for r in train_rows]

val_parts = [get_text_and_rule(r) for r in val_rows]          
val_labels = [is_malicious(r["label"]) for r in val_rows]
val_rule_scores = [rule_score(base) for _, base in val_parts]
