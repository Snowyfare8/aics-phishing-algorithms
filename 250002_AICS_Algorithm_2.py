# Weighted-heuristic Algorithm
from pathlib import Path
import pandas as pd

dataset1_path = Path(__file__).with_name("phishingdataset1.csv")
results_path = Path(__file__).with_name("weighted_results_dataset.csv")

sus_subject_markers = ["urgent", "action required", "confirm your identity", "guaranteed", "cum", "bank", "free", "cry for help",
"life insurance", "give away", "claim", "collect ", "adult", "deals",
"money", "you won", "dollars", "bill", "special", "financial", "offer", "viagra", "save", "warranties", "breasts", "legal", "advice"]
sus_finance_body_markers = ["call now", "huge cash", "today", "information", "insurance", "interest", "finance", "credit",
"cash", "debt", "loan", "personal", "bank", "mortgage", "dollars", 
"consultation", "info", "payment", "invoice", "billing"]
sus_insurance_body_markers = ["insurance", "warranty", "warranties", "attorney", "legal",]
sus_job_searching_body_markers = ["resume", "job"]
sus_nsfw_body_markers = ["sex", "adult", "sexy", "porn", "penis", "viagra", "18", "breasts", "slut"]
sus_lure_body_markers = ["guaranteed", "please", "save", "click here", "free", "verify", "trusted","special", "visit our sites", "send", "absolutely", "enter"]
sus_discount_body_markers = ["discount", "sale", "offer", "savings", "limited"]
sus_personal_body_markers = ["name", "account"]
sus_reward_body_markers = ["trial", "membership", "prize", "gift card", "collect", "congratulations", "claim", "offer"]
sus_request_body_markers = ["quick favor", "help"]
sus_africa_body_markers = ["congo", "nigeria", "president", "refugee"]
sus_link_body_markers = ["adclick", "loans", "laxpress"]

whitelist_body_markers = ["posted", "yahoo", "wrote", "hotmail"]
whitelist_news_body_markers = ["new york times", "reuters", "date:"]
whitelist_link_body_markers = ["news", "yahoo"]

def weighted_heuristic(email):
    phishing_marker_threshold = 0

    subject = str(email["subject"]).lower()
    body = str(email["body"]).lower()

    # Certain lists deduct or add more.
    if any(marker in body for marker in whitelist_body_markers):
        phishing_marker_threshold -= 3

    if any(marker in body for marker in whitelist_news_body_markers):
        phishing_marker_threshold -= 3

    if any(marker in body for marker in whitelist_link_body_markers):
        phishing_marker_threshold -= 2

    if any(marker in subject for marker in sus_subject_markers):
        phishing_marker_threshold += 1

    if any(marker in body for marker in sus_finance_body_markers):
        phishing_marker_threshold += 1

    if any(marker in body for marker in sus_insurance_body_markers):
        phishing_marker_threshold += 1

    if any(marker in body for marker in sus_job_searching_body_markers):
        phishing_marker_threshold += 1

    if any(marker in body for marker in sus_nsfw_body_markers):
        phishing_marker_threshold += 2

    if any(marker in body for marker in sus_lure_body_markers):
        phishing_marker_threshold += 2

    if any(marker in body for marker in sus_discount_body_markers):
        phishing_marker_threshold += 1

    if any(marker in body for marker in sus_personal_body_markers):
        phishing_marker_threshold += 2

    if any(marker in body for marker in sus_reward_body_markers):
        phishing_marker_threshold += 3

    if any(marker in body for marker in sus_request_body_markers):
        phishing_marker_threshold += 2

    if any(marker in body for marker in sus_africa_body_markers):
        phishing_marker_threshold += 3

    if any(marker in body for marker in sus_link_body_markers):
        phishing_marker_threshold += 1

    if phishing_marker_threshold >= 5:
        return "Phishing"
    else:
        return "Legitimate"

    
def print_results():
    classified_dataset = pd.read_csv(dataset1_path)

    classified_dataset["prediction"] = classified_dataset.apply(weighted_heuristic, axis = 1)
    columns_to_drop = ['sender', 'receiver', 'date', 'subject','body', 'urls']
    results = classified_dataset.drop(columns = columns_to_drop)
    results.to_csv(results_path, index = False)
    print(f"Classified {len(classified_dataset)} emails:")
    print(classified_dataset["prediction"].value_counts().to_string())
    print(f"Saved results to {results_path}")

if __name__ == "__main__":
    print_results()