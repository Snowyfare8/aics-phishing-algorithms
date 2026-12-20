# If-then Algorithm
from pathlib import Path
import pandas as pd

dataset_path1 = Path(__file__).with_name("if_then_results_dataset.csv")
dataset_path2 = Path(__file__).with_name("weighted_results_dataset.csv")
results_path1 = Path(__file__).with_name("fit_accuracy_algorithm.csv")
results_path2 = Path(__file__).with_name("weighted_accuracy_algorithm.csv")


def count_markers(email):
    algorithm_prediction = str(email["prediction"]).capitalize()

    if email["label"] == 0 and algorithm_prediction == "Legitimate":
        return "True Negative"

    if email["label"] == 1 and algorithm_prediction == "Phishing":
        return "True Positive"

    if email["label"] == 1 and algorithm_prediction == "Legitimate":
        return "False Negative"

    if email["label"] == 0 and algorithm_prediction == "Phishing":
        return "False Positive"
    
def print_results1():
    classified_dataset1 = pd.read_csv(dataset_path1)

    classified_dataset1["check"] = classified_dataset1.apply(count_markers, axis=1)
    classified_dataset1.to_csv(results_path1, index = False)
    print(f"Checked {len(classified_dataset1)} predictions:")
    print(classified_dataset1["check"].value_counts().to_string())
    print(f"Saved first results to {results_path1}")

def print_results2():
    classified_dataset2 = pd.read_csv(dataset_path2)

    classified_dataset2["check"] = classified_dataset2.apply(count_markers, axis=1)
    classified_dataset2.to_csv(results_path2, index = False)
    print(f"Checked {len(classified_dataset2)} predictions:")
    print(classified_dataset2["check"].value_counts().to_string())
    print(f"Saved first results to {results_path2}")

def select_menu():
    print("1. Fixed If-then")
    print("2. Weighted-heuristic")
    user_input = input("Which algorithm output will be checked? ")
    if user_input == "1":
        print_results1()

    if user_input == "2":
        print_results2()

if __name__ == "__main__":
    select_menu()