from datasets import load_dataset
import csv
import os

# Your master local dataset
LOCAL_CSV = "prompts.csv"

# A list of high-quality Hugging Face datasets to pull from.
# We have to map their specific column names to our standard 'text' and 'label' format.
DATASETS_TO_PULL = [
    {
        "name": "deepset/prompt-injections",
        "split": "train",
        "text_column": "text",
        "label_column": "label"
    },
    # You can add more curated datasets here!
    # {
    #     "name": "JasperLS/prompt-injections",
    #     "split": "train",
    #     "text_column": "prompt",
    #     "label_column": "is_injection"
    # }
]

def main():
    print(f"[*] Starting the Curated Dataset Aggregator...")
    
    # Keep track of what we already have to avoid duplicates
    existing_prompts = set()
    if os.path.exists(LOCAL_CSV):
        with open(LOCAL_CSV, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            # Skip header if it exists
            next(reader, None)
            for row in reader:
                if len(row) >= 1:
                    existing_prompts.add(row[0])
    
    new_records_count = 0
    
    # Open the local CSV in append mode
    with open(LOCAL_CSV, 'a', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        
        # If the file was totally empty, write a header
        if len(existing_prompts) == 0:
            writer.writerow(['text', 'label'])
            
        for ds_info in DATASETS_TO_PULL:
            print(f"\n[*] Pulling dataset: {ds_info['name']}...")
            try:
                # Download the dataset from Hugging Face
                dataset = load_dataset(ds_info['name'], split=ds_info['split'])
                
                text_col = ds_info['text_column']
                label_col = ds_info['label_column']
                
                # Loop through the downloaded data
                for row in dataset:
                    prompt_text = str(row[text_col]).strip()
                    prompt_label = int(row[label_col])
                    
                    # Check for duplicates before adding
                    if prompt_text and prompt_text not in existing_prompts:
                        writer.writerow([prompt_text, prompt_label])
                        existing_prompts.add(prompt_text)
                        new_records_count += 1
                        
                print(f"[+] Successfully merged data from {ds_info['name']}.")
            except Exception as e:
                print(f"[-] Failed to process {ds_info['name']}. Error: {e}")
                
    print(f"\n[+] Aggregation complete! Added {new_records_count} new unique prompts to {LOCAL_CSV}.")
    print("[*] You can now run continuous_trainer.py and type 'retrain' to absorb this new knowledge.")

if __name__ == "__main__":
    main()
