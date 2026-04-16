"""
Interactive Risk Tester — paste a list of values, get prediction.
Usage:  python test_sample.py
"""

import re
import numpy as np
from anomaly_detection import get_trained_model, predict_risk, load_model, save_model, append_and_retrain

N_FEATURES = 16

def main():
    print()
    print("=" * 60)
    print("  NETWORK ANOMALY DETECTION (Persistent Model)")
    print("=" * 60)

    print("\n[*] Loading model.pkl...")
    model, feature_cols = load_model("model.pkl")
    
    if model is None:
        print("[!] No model.pkl found. Training initial model from CSV...")
        model, feature_cols = get_trained_model()
        save_model(model, feature_cols, "model.pkl")
        print("[*] Created model.pkl")
        
    print("[*] Model ready!\n")

    print("  Enter 16 values as a list:")
    print("  [packet_size, inter_arrival_time, src_port, dst_port,")
    print("   packet_count_5s, spectral_entropy, frequency_band_energy,")
    print("   TCP, UDP, src_ip_1.2, src_ip_1.3, dst_ip_1.5, dst_ip_1.6,")
    print("   FIN, SYN, SYN-ACK]")
    print()

    while True:
        try:
            raw = input("  Enter input: ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if not raw or raw.lower() in ("quit", "exit", "q"):
            break

        # Parse list input
        raw = re.sub(r"^\[|\]$", "", raw).strip()
        parts = re.split(r"[,\s]+", raw)
        parts = [p for p in parts if p]

        if len(parts) != N_FEATURES:
            print(f"  [!] Expected {N_FEATURES} values, got {len(parts)}.\n")
            continue

        try:
            values = [float(p) for p in parts]
        except ValueError as e:
            print(f"  [!] {e}\n")
            continue

        # Auto-normalise ports
        if values[2] > 1.0:
            values[2] /= 65535.0
        if values[3] > 1.0:
            values[3] /= 65535.0

        predict_risk(model, feature_cols, values, verbose=True)
        
        # --- NEW LOGIC: Update Dataset & Model ---
        add_q = input("\n  Add this input to dataset and update model? (y/n) [n]: ").strip().lower()
        if add_q in ('y', 'yes'):
            label_q = input("  Is this normal traffic (0) or anomaly (1)? ").strip()
            if label_q in ('0', '1'):
                # Append and retrain
                model, feature_cols = append_and_retrain(values, feature_cols, int(label_q))
                print("  [+] System updated successfully!\n")
            else:
                print("  [-] Invalid label, skipped adding.\n")
        else:
            print()

    print("[*] Bye!")

if __name__ == "__main__":
    main()
