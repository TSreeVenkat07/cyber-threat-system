"""
Generate Large Diverse Cyber Threat Dataset
Creates 1000+ realistic threat entries with varied patterns
"""

import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta

def generate_large_dataset(num_entries=1000):
    """Generate diverse cyber threat dataset"""
    
    print(f"\n{'='*70}")
    print(f"GENERATING LARGE CYBER THREAT DATASET")
    print(f"{'='*70}")
    print(f"Target entries: {num_entries}")
    
    # Attack type configurations
    attack_configs = {
        'DDoS Attack': {
            'ports': [80, 443, 8080, 53],
            'packet_size_range': (50000, 65535),
            'duration_range': (1, 10),
            'failed_logins_range': (0, 0),
            'entropy_range': (2.0, 4.5)
        },
        'Brute Force Attack': {
            'ports': [22, 3389, 21, 23, 445],
            'packet_size_range': (512, 2048),
            'duration_range': (60, 300),
            'failed_logins_range': (5, 50),
            'entropy_range': (6.0, 8.5)
        },
        'Malware Infection': {
            'ports': [443, 8080, 4444, 1337],
            'packet_size_range': (1024, 8192),
            'duration_range': (180, 600),
            'failed_logins_range': (0, 2),
            'entropy_range': (7.5, 9.5)
        },
        'SQL Injection': {
            'ports': [3306, 1433, 5432, 1521],
            'packet_size_range': (1024, 4096),
            'duration_range': (30, 300),
            'failed_logins_range': (0, 3),
            'entropy_range': (5.5, 8.0)
        },
        'Zero-Day Exploit': {
            'ports': [8080, 8443, 9090, 7001],
            'packet_size_range': (2048, 8192),
            'duration_range': (120, 600),
            'failed_logins_range': (0, 5),
            'entropy_range': (7.0, 9.8)
        },
        'Phishing Attempt': {
            'ports': [25, 587, 465, 110],
            'packet_size_range': (256, 1024),
            'duration_range': (10, 120),
            'failed_logins_range': (0, 1),
            'entropy_range': (3.0, 6.0)
        }
    }
    
    # IP address pools
    source_ip_pools = [
        '192.168.{}.{}',  # Internal
        '10.{}.{}.{}',    # Private
        '172.16.{}.{}',   # Private
        '203.0.113.{}',   # Test
        '198.51.100.{}',  # Test
        '192.0.2.{}'      # Test
    ]
    
    dest_ip_pools = [
        '10.0.0.{}',      # Internal servers
        '192.168.1.{}',   # Internal network
        '172.20.0.{}'     # Internal
    ]
    
    protocols = ['TCP', 'UDP', 'ICMP']
    
    data = []
    
    for i in range(num_entries):
        # Randomly select attack type
        attack_type = random.choice(list(attack_configs.keys()))
        config = attack_configs[attack_type]
        
        # Generate random source IP
        ip_template = random.choice(source_ip_pools)
        if ip_template.count('{}') == 2:
            source_ip = ip_template.format(
                random.randint(1, 254),
                random.randint(1, 254)
            )
        elif ip_template.count('{}') == 3:
            source_ip = ip_template.format(
                random.randint(1, 254),
                random.randint(1, 254),
                random.randint(1, 254)
            )
        else:
            source_ip = ip_template.format(random.randint(1, 254))
        
        # Generate random destination IP
        dest_template = random.choice(dest_ip_pools)
        dest_ip = dest_template.format(random.randint(1, 254))
        
        # Generate features based on attack type
        port = random.choice(config['ports'])
        protocol = random.choice(protocols)
        packet_size = random.randint(*config['packet_size_range'])
        duration = random.randint(*config['duration_range'])
        failed_logins = random.randint(*config['failed_logins_range'])
        payload_entropy = round(random.uniform(*config['entropy_range']), 2)
        
        # Add some noise/variation
        packet_size += random.randint(-100, 100)
        duration += random.randint(-10, 10)
        payload_entropy += random.uniform(-0.3, 0.3)
        
        # Ensure values are within valid ranges
        packet_size = max(64, min(65535, packet_size))
        duration = max(1, duration)
        payload_entropy = max(0.0, min(10.0, payload_entropy))
        
        # Generate random timestamp (last 24 hours)
        timestamp = datetime.now() - timedelta(minutes=random.randint(0, 1440))
        
        data.append({
            'timestamp': timestamp,
            'source_ip': source_ip,
            'dest_ip': dest_ip,
            'port': port,
            'protocol': protocol,
            'packet_size': packet_size,
            'duration': duration,
            'failed_logins': failed_logins,
            'payload_entropy': round(payload_entropy, 2),
            'attack_type': attack_type
        })
        
        if (i + 1) % 100 == 0:
            print(f"Generated {i + 1}/{num_entries} entries...")
    
    # Create DataFrame
    df = pd.DataFrame(data)
    
    # Shuffle to mix attack types
    df = df.sample(frac=1).reset_index(drop=True)
    
    # Save to CSV
    output_file = 'cyber_logs_large.csv'
    df.to_csv(output_file, index=False)
    
    print(f"\n{'='*70}")
    print(f"✓ Dataset generated successfully!")
    print(f"✓ File: {output_file}")
    print(f"✓ Total entries: {len(df)}")
    print(f"\nAttack type distribution:")
    print(df['attack_type'].value_counts())
    print(f"{'='*70}\n")
    
    return df

if __name__ == "__main__":
    # Generate 1000 diverse entries
    df = generate_large_dataset(1000)
    
    print("\nSample entries:")
    print(df.head(10))
