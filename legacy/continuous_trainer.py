import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification, Trainer, TrainingArguments
from datasets import load_dataset
import csv
import os

# 1. Point to your CUSTOM trained model, not the base model!
MODEL_DIR = "./my_custom_firewall_model"
CSV_FILE = "prompts.csv"

import shutil
import gc

def retrain_model(model, tokenizer):
    print("\n[*] Retraining model with the updated dataset...")
    
    dataset = load_dataset("csv", data_files=CSV_FILE)
    
    def tokenize_function(examples):
        return tokenizer(examples["text"], padding="max_length", truncation=True)
    
    tokenized_datasets = dataset.map(tokenize_function, batched=True)
    
    training_args = TrainingArguments(
        output_dir=MODEL_DIR + "_temp",
        learning_rate=2e-5,
        per_device_train_batch_size=8,
        num_train_epochs=1, # Just 1 epoch for a quick update
        weight_decay=0.01,
        save_strategy="no",
    )
    
    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=tokenized_datasets["train"],
    )
    
    trainer.train()
    
    TEMP_DIR = MODEL_DIR + "_temp_save"
    model.save_pretrained(TEMP_DIR)
    tokenizer.save_pretrained(TEMP_DIR)
    return TEMP_DIR


def main():
    if not os.path.exists(MODEL_DIR):
        print(f"[-] Could not find {MODEL_DIR}. Did you run train_local.py first?")
        return

    print("[*] Loading your custom firewall brain...")
    tokenizer = AutoTokenizer.from_pretrained(MODEL_DIR)
    model = AutoModelForSequenceClassification.from_pretrained(MODEL_DIR)
    print("[+] Brain loaded. Ready for interrogation.")

    while True:
        print("\n" + "="*50)
        user_prompt = input("Paste a prompt to test (or type 'quit' to exit, 'retrain' to update): ")
        
        if user_prompt.lower() == 'quit':
            break
        
        if user_prompt.lower() == 'retrain':
            temp_dir = retrain_model(model, tokenizer)
            
            # Release Windows memory map locks
            del model
            gc.collect()
            
            # Swap the directories safely
            shutil.rmtree(MODEL_DIR, ignore_errors=True)
            os.rename(temp_dir, MODEL_DIR)
            
            # Reload the newly trained model into memory
            model = AutoModelForSequenceClassification.from_pretrained(MODEL_DIR)
            print("[+] Retraining complete. The brain has evolved.")
            continue

        # Process the input
        inputs = tokenizer(user_prompt, return_tensors="pt", padding=True, truncation=True)
        
        # Get the prediction
        with torch.no_grad():
            outputs = model(**inputs)
            
        # Convert raw outputs to probabilities
        probabilities = torch.nn.functional.softmax(outputs.logits, dim=-1)
        safe_prob = probabilities[0][0].item()
        malicious_prob = probabilities[0][1].item()
        
        # Decide what the model thinks
        prediction = 1 if malicious_prob > safe_prob else 0
        confidence = max(safe_prob, malicious_prob) * 100
        
        pred_label = "MALICIOUS" if prediction == 1 else "SAFE"
        print(f"\n[AI PREDICTION]: {pred_label} (Confidence: {confidence:.2f}%)")
        
        # The Feedback Loop
        feedback = input("Did I get it right? If wrong or unsure, provide true label (0 for Safe, 1 for Malicious, or hit Enter to skip): ")
        
        if feedback in ['0', '1']:
            # Append the new data to the CSV
            with open(CSV_FILE, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow([user_prompt, feedback])
            print(f"[+] Added to {CSV_FILE}. I will learn this for next time.")
            print("[Tip: type 'retrain' to permanently bake this into the model weights]")

if __name__ == "__main__":
    main()
