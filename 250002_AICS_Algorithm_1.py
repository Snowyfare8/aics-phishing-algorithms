# Fixed if-then algorithm 
from pathlib import Path
import pandas as pd

dataset1_path = Path(__file__).with_name("phishingdataset1.csv")
dataset2_path = Path(__file__).with_name("phishingdataset2.csv")
results_path = Path(__file__).with_name("if_then_results_dataset.csv")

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

def fixed_if_then(email):

    subject = str(email["subject"]).lower()
    body = str(email["body"]).lower()

    master_whitelist = [

        whitelist_body_markers,
        whitelist_news_body_markers,
        whitelist_link_body_markers

    ]

    suspicious_markers_master_list = [

        sus_finance_body_markers,
        sus_insurance_body_markers,
        sus_job_searching_body_markers,
        sus_nsfw_body_markers,
        sus_lure_body_markers,
        sus_discount_body_markers,
       sus_personal_body_markers,
        sus_reward_body_markers,
        sus_request_body_markers,
        sus_africa_body_markers,
        sus_link_body_markers

    ]

    for master_whitelist in master_whitelist:
        if any(marker in body for marker in master_whitelist):
            return "Legitimate"

    for suspicious_markers_master_list in suspicious_markers_master_list:
        if any(marker in body for marker in suspicious_markers_master_list):
            return "Phishing"
        return "Legitimate"
        
    for suspicious_markers_master_list in suspicious_markers_master_list:
        if any(marker in subject for marker in suspicious_markers_master_list):
            return "Phishing"
        return "Legitimate"


def print_results():
    classified_dataset = pd.read_csv(dataset1_path)

    classified_dataset["prediction"] = classified_dataset.apply(fixed_if_then, axis = 1)
    columns_to_drop = ['sender', 'receiver', 'date', 'subject','body', 'urls']
    results = classified_dataset.drop(columns = columns_to_drop)
    results.to_csv(results_path, index = False)
    print(f"Classified {len(classified_dataset)} emails:")
    print(classified_dataset["prediction"].value_counts().to_string())
    print(f"Saved results to {results_path}")

if __name__ == "__main__":
    print_results()