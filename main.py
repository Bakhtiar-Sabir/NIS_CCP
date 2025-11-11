# main.py
"""
Affine-Playfair Cipher Dashboard
Integrated tool for encryption, decryption, and cryptanalysis
"""

import os
import sys
import subprocess
import argparse
from typing import Optional

def clear_screen():
    """Clear the terminal screen"""
    os.system('cls' if os.name == 'nt' else 'clear')

def print_banner():
    """Print program banner"""
    print("=" * 60)
    print("       AFFINE-PLAYFAIR CIPHER DASHBOARD")
    print("=" * 60)
    print()

def get_user_choice():
    """Display main menu and get user choice"""
    print("Please select an operation:")
    print("1. Encrypt a message")
    print("2. Decrypt a message (with known keys)")
    print("3. Attack ciphertext (unknown keys - cryptanalysis)")
    print("4. Batch encrypt from file")
    print("5. Batch decrypt from file")
    print("6. Exit")
    print()
    
    while True:
        choice = input("Enter your choice (1-6): ").strip()
        if choice in ['1', '2', '3', '4', '5', '6']:
            return choice
        else:
            print("Invalid choice. Please enter 1-6.")

def get_affine_keys():
    """Get valid Affine cipher keys from user"""
    while True:
        try:
            a = int(input("Enter Affine key 'a' (must be coprime with 26): "))
            b = int(input("Enter Affine key 'b' (0-25): "))
            
            # Check if a is valid
            valid_a = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]
            if a in valid_a:
                return a, b
            else:
                print(f"Error: 'a' must be one of {valid_a}")
        except ValueError:
            print("Please enter valid integers.")

def get_playfair_key():
    """Get Playfair key from user"""
    key = input("Enter Playfair key phrase: ").strip()
    if not key:
        key = "COMPLEXKEYPHRASE"  # default
        print(f"Using default key: {key}")
    return key

def encrypt_interactive():
    """Interactive encryption"""
    print("\n--- ENCRYPTION ---")
    
    # Get input
    plaintext = input("Enter plaintext to encrypt: ").strip()
    if not plaintext:
        print("No plaintext provided!")
        return
    
    # Get keys
    print("\nAffine Cipher Keys:")
    a, b = get_affine_keys()
    pf_key = get_playfair_key()
    
    # Execute encryption
    try:
        result = subprocess.run([
            'python', 'Encryption.py', 
            '--plaintext', plaintext,
            '--affine-a', str(a),
            '--affine-b', str(b),
            '--pf-key', pf_key
        ], capture_output=True, text=True, check=True)
        
        ciphertext = result.stdout.strip()
        print(f"\n✅ Encryption Successful!")
        print(f"Plaintext:  {plaintext}")
        print(f"Ciphertext: {ciphertext}")
        print(f"Affine Key: (a={a}, b={b})")
        print(f"Playfair Key: {pf_key}")
        
    except subprocess.CalledProcessError as e:
        print(f"❌ Encryption failed: {e}")

def decrypt_interactive():
    """Interactive decryption"""
    print("\n--- DECRYPTION ---")
    
    # Get input
    ciphertext = input("Enter ciphertext to decrypt: ").strip()
    if not ciphertext:
        print("No ciphertext provided!")
        return
    
    # Check if user wants to try all affine keys
    try_all = input("Try all Affine keys? (y/n): ").lower().strip() == 'y'
    
    if try_all:
        # Brute force affine keys
        pf_key = get_playfair_key()
        try:
            result = subprocess.run([
                'python', 'Decryption.py',
                '--ciphertext', ciphertext,
                '--pf-key', pf_key,
                '--try-all-affine',
                '--top', '10'
            ], capture_output=True, text=True, check=True)
            
            print(f"\n🔍 Top 10 Decryption Candidates:")
            print(result.stdout)
            
        except subprocess.CalledProcessError as e:
            print(f"❌ Decryption failed: {e}")
    
    else:
        # Use specific keys
        print("\nAffine Cipher Keys:")
        a, b = get_affine_keys()
        pf_key = get_playfair_key()
        
        try:
            result = subprocess.run([
                'python', 'Decryption.py',
                '--ciphertext', ciphertext,
                '--affine-a', str(a),
                '--affine-b', str(b),
                '--pf-key', pf_key
            ], capture_output=True, text=True, check=True)
            
            plaintext = result.stdout.strip()
            print(f"\n✅ Decryption Successful!")
            print(f"Ciphertext: {ciphertext}")
            print(f"Plaintext:  {plaintext}")
            
        except subprocess.CalledProcessError as e:
            print(f"❌ Decryption failed: {e}")

def attack_interactive():
    """Interactive cryptanalysis"""
    print("\n--- CRYPTANALYSIS ATTACK ---")
    print("This will attempt to break the cipher without knowing the keys.")
    print("Note: This may take several minutes depending on settings.")
    
    ciphertext = input("Enter ciphertext to attack: ").strip()
    if not ciphertext:
        print("No ciphertext provided!")
        return
    
    # Get attack parameters
    try:
        time_budget = int(input("Time budget per run (seconds, default 20): ") or "20")
        runs = int(input("Number of runs (default 3): ") or "3")
        verbose = input("Verbose output? (y/n, default n): ").lower().strip() == 'y'
    except ValueError:
        print("Using default parameters.")
        time_budget = 20
        runs = 3
        verbose = False
    
    # Execute attack
    cmd = [
        'python', 'Attack_Simulation.py',
        '--ciphertext', ciphertext,
        '--time-budget', str(time_budget),
        '--runs', str(runs)
    ]
    
    if verbose:
        cmd.append('--verbose')
    
    try:
        print(f"\n🚀 Starting attack with {runs} runs, {time_budget}s each...")
        print("This may take a while. Please wait...\n")
        
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        print("✅ Attack Completed!")
        print(result.stdout)
        
    except subprocess.CalledProcessError as e:
        print(f"❌ Attack failed: {e}")
        if e.stderr:
            print(f"Error details: {e.stderr}")

def batch_encrypt():
    """Batch encryption from file"""
    print("\n--- BATCH ENCRYPTION ---")
    
    infile = input("Enter input file path: ").strip()
    outfile = input("Enter output file path: ").strip()
    
    if not os.path.exists(infile):
        print(f"❌ Input file '{infile}' not found!")
        return
    
    print("\nAffine Cipher Keys:")
    a, b = get_affine_keys()
    pf_key = get_playfair_key()
    
    try:
        result = subprocess.run([
            'python', 'Encryption.py',
            '--infile', infile,
            '--outfile', outfile,
            '--affine-a', str(a),
            '--affine-b', str(b),
            '--pf-key', pf_key
        ], capture_output=True, text=True, check=True)
        
        print(f"✅ Batch encryption completed!")
        print(f"Input:  {infile}")
        print(f"Output: {outfile}")
        
    except subprocess.CalledProcessError as e:
        print(f"❌ Batch encryption failed: {e}")

def batch_decrypt():
    """Batch decryption from file"""
    print("\n--- BATCH DECRYPTION ---")
    
    infile = input("Enter input file path: ").strip()
    outfile = input("Enter output file path: ").strip()
    
    if not os.path.exists(infile):
        print(f"❌ Input file '{infile}' not found!")
        return
    
    print("\nAffine Cipher Keys:")
    a, b = get_affine_keys()
    pf_key = get_playfair_key()
    
    try:
        result = subprocess.run([
            'python', 'Decryption.py',
            '--infile', infile,
            '--outfile', outfile,
            '--affine-a', str(a),
            '--affine-b', str(b),
            '--pf-key', pf_key
        ], capture_output=True, text=True, check=True)
        
        print(f"✅ Batch decryption completed!")
        print(f"Input:  {infile}")
        print(f"Output: {outfile}")
        
    except subprocess.CalledProcessError as e:
        print(f"❌ Batch decryption failed: {e}")

def main():
    """Main dashboard function"""
    clear_screen()
    print_banner()
    
    while True:
        choice = get_user_choice()
        
        if choice == '1':
            encrypt_interactive()
        elif choice == '2':
            decrypt_interactive()
        elif choice == '3':
            attack_interactive()
        elif choice == '4':
            batch_encrypt()
        elif choice == '5':
            batch_decrypt()
        elif choice == '6':
            print("\nThank you for using the Affine-Playfair Cipher Dashboard!")
            print("Goodbye! 👋")
            break
        
        # Wait for user to continue
        if choice != '6':
            input("\nPress Enter to continue...")
            clear_screen()
            print_banner()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nProgram interrupted by user. Goodbye!")
    except Exception as e:
        print(f"\n❌ An unexpected error occurred: {e}")
        print("Please make sure all required files (Encryption.py, Decryption.py, Attack_Simulation.py) are in the same directory.")
        