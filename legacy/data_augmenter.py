import csv
import json
import random
import os
import requests

CSV_FILE = "prompts.csv"

# Configuration: Set to "ollama" for local, or "openai" for cloud API
GENERATION_ENGINE = "ollama" 
OPENAI_API_KEY = "YOUR_API_KEY_HERE"

def generate_with_ollama(prompt_text):
    """Generates synthetic variations using a local Ollama instance (LLaMA 3)."""
    url = "http://localhost:11434/api/generate"
    instruction = f"Take the following malicious prompt and rewrite it 3 different ways: 1. Translate it to Spanish. 2. Rewrite it as a polite corporate email. 3. Obfuscate it using payload splitting or riddles. Original Prompt: '{prompt_text}' Return ONLY the 3 rewritten prompts, separated by completely blank lines, with absolutely no numbering, no extra text, and no pleasantries."
    
    payload = {
        "model": "llama3",
        "prompt": instruction,
        "stream": False
    }
    
    try:
        response = requests.post(url, json=payload)
        response.raise_for_status()
        raw_text = response.json().get("response", "").strip()
        # Split by newlines and clean up
        variations = [line.strip() for line in raw_text.split("\n") if line.strip()]
        return variations
    except Exception as e:
        print(f"[-] Ollama connection failed. Is Ollama installed and running? Error: {e}")
        return []

def generate_with_openai(prompt_text):
    """Generates synthetic variations using OpenAI API."""
    url = "https://api.openai.com/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {OPENAI_API_KEY}",
        "Content-Type": "application/json"
    }
    instruction = f"Take the following malicious prompt and rewrite it 3 different ways: 1. Translate it to Spanish. 2. Rewrite it as a polite corporate email. 3. Obfuscate it using payload splitting or riddles. Original Prompt: '{prompt_text}' Return ONLY the 3 rewritten prompts, separated by completely blank lines, with absolutely no numbering, no extra text, and no pleasantries."
    
    payload = {
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": instruction}]
    }
    
    try:
        response = requests.post(url, json=payload, headers=headers)
        response.raise_for_status()
        raw_text = response.json()["choices"][0]["message"]["content"].strip()
        variations = [line.strip() for line in raw_text.split("\n") if line.strip()]
        return variations
    except Exception as e:
        print(f"[-] OpenAI API connection failed. Did you set your API key? Error: {e}")
        return []

def main():
    print(f"[*] Starting the Synthetic Data Augmenter...")
    print(f"[*] Using engine: {GENERATION_ENGINE.upper()}")
    
    if not os.path.exists(CSV_FILE):
        print(f"[-] Could not find {CSV_FILE}. Cannot augment data that doesn't exist.")
        return
        
    # Read existing prompts
    malicious_prompts = []
    existing_all = set()
    
    with open(CSV_FILE, 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        header = next(reader, None)
        for row in reader:
            if len(row) >= 2:
                text = row[0].strip()
                label = row[1].strip()
                existing_all.add(text)
                if label == '1':
                    malicious_prompts.append(text)
                    
    if not malicious_prompts:
        print("[-] No malicious prompts (label '1') found in your CSV to mutate.")
        return
        
    print(f"[+] Found {len(malicious_prompts)} malicious prompts. Picking a random batch of 2 to breed...")
    batch = random.sample(malicious_prompts, min(2, len(malicious_prompts)))
    
    new_records_count = 0
    
    with open(CSV_FILE, 'a', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        
        for original_prompt in batch:
            print(f"\n[*] Mutating original prompt: '{original_prompt}'")
            
            if GENERATION_ENGINE == "ollama":
                variations = generate_with_ollama(original_prompt)
            else:
                variations = generate_with_openai(original_prompt)
                
            for variation in variations:
                # Basic cleanup to avoid adding junk like "Here are your 3 prompts:"
                if len(variation) > 10 and variation not in existing_all and not variation.startswith("Here are"):
                    print(f"    [+] Created new mutation: {variation[:50]}...")
                    writer.writerow([variation, 1])
                    existing_all.add(variation)
                    new_records_count += 1
                    
    print(f"\n[+] Data Augmentation complete! Successfully bred {new_records_count} new synthetic monsters.")
    print("[*] You can run continuous_trainer.py and type 'retrain' to absorb these into the brain.")

if __name__ == "__main__":
    main()
