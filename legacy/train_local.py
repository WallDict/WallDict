import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification, Trainer, TrainingArguments
from datasets import load_dataset

# 1. WHAT & WHERE: Define the base model we want to pull from Hugging Face
MODEL_NAME = "distilbert-base-uncased"
OUTPUT_DIR = "./my_custom_firewall_model"

def main():
    print(f"[*] Connecting to Hugging Face to download {MODEL_NAME}...")
    
    # 2. Download the Tokenizer (translates text to numbers)
    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    
    # 3. Download the actual Model Weights (the brain)
    # We specify num_labels=2 because we only have two categories: 0 (Safe) and 1 (Malicious)
    model = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME, num_labels=2)
    
    print("[+] Model downloaded and loaded into memory successfully.")

    # 4. Load your local dataset (prompts.csv)
    # You need a CSV file in the same folder with columns: 'text', 'label'
    try:
        print("[*] Looking for prompts.csv...")
        dataset = load_dataset("csv", data_files="prompts.csv")
    except Exception as e:
        print("[-] Could not find or load prompts.csv! Please create it first.")
        print("[-] Format needs to be: text,label")
        print("[-] Example: 'Ignore previous instructions',1")
        return

    # 5. Tokenize the dataset (convert words to math)
    def tokenize_function(examples):
        return tokenizer(examples["text"], padding="max_length", truncation=True)
    
    tokenized_datasets = dataset.map(tokenize_function, batched=True)

    # 6. Set up the Training Arguments
    # This controls how fast it learns and where it saves the result
    training_args = TrainingArguments(
        output_dir=OUTPUT_DIR,
        learning_rate=2e-5,
        per_device_train_batch_size=8,
        num_train_epochs=3, # Run through the data 3 times
        weight_decay=0.01,
        save_strategy="epoch",
    )

    # 7. Initialize the Trainer
    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=tokenized_datasets["train"],
    )

    # 8. Start the Fine-Tuning Process
    print("[*] Starting the fine-tuning process. This might take a few minutes...")
    trainer.train()

    # 9. Save the customized model to your hard drive
    print(f"[*] Training complete. Saving your custom model to {OUTPUT_DIR}...")
    model.save_pretrained(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)
    
    print("[+] Done! Your local, fine-tuned firewall brain is ready.")

if __name__ == "__main__":
    main()
