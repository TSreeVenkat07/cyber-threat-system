"""
Demo Module - Cyber Attack Simulation with Web Dashboard
Simulates realistic cyber attacks and displays results in web dashboard
"""

import random
import json
import os
import webbrowser
import uuid
from datetime import datetime
from predict import CyberThreatPredictor
from risk_engine import MissionAwareRiskEngine

class CyberAttackSimulator:
    def __init__(self):
        """Initialize the simulator"""
        self.predictor = CyberThreatPredictor()
        self.risk_engine = MissionAwareRiskEngine()
        self.dashboard_file = 'dashboard.html'
        self.data_file = 'threats.json'
        self.threats_list = []  # Store all detected threats
        
        # Define simulation scenarios
        self.attack_scenarios = [
            {
                'name': 'Brute Force on Command Server',
                'data': {
                    'source_ip': '192.168.1.45',
                    'dest_ip': '10.0.0.5',
                    'port': 22,
                    'protocol': 'TCP',
                    'packet_size': 1024,
                    'duration': 120,
                    'failed_logins': 15,
                    'payload_entropy': 7.2
                },
                'asset': 'Command & Control Server',
                'mission_phase': 'ACTIVE_MISSION'
            },
            {
                'name': 'DDoS on Communication Hub',
                'data': {
                    'source_ip': '203.0.113.42',
                    'dest_ip': '10.0.0.8',
                    'port': 80,
                    'protocol': 'TCP',
                    'packet_size': 65535,
                    'duration': 5,
                    'failed_logins': 0,
                    'payload_entropy': 3.1
                },
                'asset': 'Communication Hub',
                'mission_phase': 'CRITICAL_OPERATIONS'
            },
            {
                'name': 'Malware on Surveillance System',
                'data': {
                    'source_ip': '198.51.100.23',
                    'dest_ip': '10.0.0.12',
                    'port': 443,
                    'protocol': 'TCP',
                    'packet_size': 2048,
                    'duration': 300,
                    'failed_logins': 0,
                    'payload_entropy': 8.5
                },
                'asset': 'Surveillance System',
                'mission_phase': 'ACTIVE_MISSION'
            },
            {
                'name': 'SQL Injection on Intelligence Database',
                'data': {
                    'source_ip': '192.0.2.156',
                    'dest_ip': '10.0.0.20',
                    'port': 3306,
                    'protocol': 'TCP',
                    'packet_size': 1536,
                    'duration': 180,
                    'failed_logins': 0,
                    'payload_entropy': 6.8
                },
                'asset': 'Intelligence Database',
                'mission_phase': 'ACTIVE_MISSION'
            },
            {
                'name': 'Zero-Day Exploit on Weapon System',
                'data': {
                    'source_ip': '10.1.1.99',
                    'dest_ip': '10.0.0.25',
                    'port': 8080,
                    'protocol': 'TCP',
                    'packet_size': 4096,
                    'duration': 450,
                    'failed_logins': 0,
                    'payload_entropy': 9.1
                },
                'asset': 'Weapon System',
                'mission_phase': 'CRITICAL_OPERATIONS'
            },
            {
                'name': 'Phishing on Support Server',
                'data': {
                    'source_ip': '172.16.0.88',
                    'dest_ip': '10.0.0.15',
                    'port': 25,
                    'protocol': 'TCP',
                    'packet_size': 512,
                    'duration': 60,
                    'failed_logins': 0,
                    'payload_entropy': 4.2
                },
                'asset': 'Support Server',
                'mission_phase': 'PEACETIME'
            }
        ]
    
    def update_dashboard(self, assessment, source_ip):
        """Update dashboard with new threat data"""
        
        # Calculate sequential ID (e.g., 1, 2, 3...)
        next_id = len(self.threats_list) + 1
        
        threat_data = {
            'threat_id': str(next_id),  # Simple sequential ID
            'attack_type': assessment['attack_type'],
            'source_ip': source_ip,
            'target_asset': assessment['asset'],
            'confidence': round(assessment['ai_confidence'] * 100, 0),
            'risk_score': round(assessment['risk_score'], 1),
            'threat_level': assessment['threat_level'],
            'asset_criticality': assessment['asset_criticality'],
            'mission_phase': assessment['mission_phase'],
            'timestamp': datetime.now().strftime('%H:%M:%S UTC'),
            'actions': assessment['recommended_actions'],
            'attack_severity': assessment['attack_severity'],
            'mission_urgency': assessment['mission_urgency'],
            'automation_level': assessment['automation_level'],
            'human_approval_required': assessment['human_approval_required']
        }
        
        self.threats_list.append(threat_data)
        
        # Save to JSON
        dashboard_data = {
            'threats': self.threats_list,
            'count': len(self.threats_list),
            'generated_at': datetime.now().isoformat()
        }
        
        with open(self.data_file, 'w', encoding='utf-8') as f:
            json.dump(dashboard_data, f, indent=2)
            
        # Also save to JS for local dashboard (Bypasses CORS)
        with open('threat_data.js', 'w', encoding='utf-8') as f:
            f.write(f"window.THREAT_DATA = {json.dumps(dashboard_data, indent=2)};")
    
    def open_dashboard(self):
        """Open dashboard in Chrome browser"""
        dashboard_path = os.path.abspath(self.dashboard_file)
        dashboard_url = f'file:///{dashboard_path}'
        
        print(f"\n{'='*70}")
        print("🌐 OPENING WEB DASHBOARD IN CHROME")
        print(f"{'='*70}")
        print(f"Dashboard URL: {dashboard_url}")
        
        # Try to open in Chrome
        chrome_path = None
        if os.name == 'nt':  # Windows
            chrome_paths = [
                r'C:\Program Files\Google\Chrome\Application\chrome.exe',
                r'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe',
                os.path.expanduser(r'~\AppData\Local\Google\Chrome\Application\chrome.exe')
            ]
            for path in chrome_paths:
                if os.path.exists(path):
                    chrome_path = path
                    break
        
        if chrome_path:
            webbrowser.register('chrome', None, webbrowser.BackgroundBrowser(chrome_path))
            webbrowser.get('chrome').open(dashboard_url, new=2)
        else:
            webbrowser.open(dashboard_url, new=2)
        
        print("✓ Dashboard opened in browser")
        print(f"{'='*70}\n")
    
    def simulate_attack(self, scenario):
        """Simulate a single attack scenario"""
        print(f"\n{'='*50}")
        print(f"SIMULATING: {scenario['name']}")
        print(f"{'='*50}\n")
        
        # Get prediction
        prediction = self.predictor.predict(scenario['data'])
        
        # Assess threat
        assessment = self.risk_engine.assess_threat(
            prediction,
            scenario['asset'],
            scenario['mission_phase']
        )
        
        # Update dashboard with this threat
        self.update_dashboard(assessment, scenario['data']['source_ip'])
        
        # Format and print report
        report = self.risk_engine.format_threat_report(
            assessment,
            scenario['data']['source_ip'],
            scenario['data']['dest_ip']
        )
        
        print(report)
        
        return assessment
    
    def run_all_scenarios(self):
        """Run all attack scenarios"""
        print("\n" + "="*60)
        print("CYBER ATTACK SIMULATION - MISSION-AWARE AI SYSTEM")
        print("="*60)
        
        assessments = []
        for scenario in self.attack_scenarios:
            assessment = self.simulate_attack(scenario)
            assessments.append(assessment)
            input("\nPress Enter to continue to next scenario...")
        
        print("\n" + "="*60)
        print("SIMULATION COMPLETE")
        print(f"Total Attacks Simulated: {len(assessments)}")
        print("="*60 + "\n")
        
        return assessments
    
    def run_single_demo(self):
        """Run a single demo attack (the one from requirements)"""
        # Use the first scenario (Brute Force on Command Server)
        scenario = self.attack_scenarios[0]
        assessment = self.simulate_attack(scenario)
        return assessment
    
    def run_random_attack(self):
        """Simulate a random attack"""
        scenario = random.choice(self.attack_scenarios)
        return self.simulate_attack(scenario)

if __name__ == "__main__":
    simulator = CyberAttackSimulator()
    
    print("\n" + "="*70)
    print("🚨 CYBER ATTACK SIMULATION - MISSION-AWARE AI SYSTEM")
    print("="*70)
    print("Dashboard will open automatically in Chrome...")
    print("="*70 + "\n")
    
    # Open dashboard first
    simulator.open_dashboard()
    
    # Run the demo that matches the requirements
    print("\nRunning demo attack scenario...")
    simulator.run_single_demo()
    
    print("\n\nWould you like to run all scenarios? (y/n): ", end='')
    choice = input().lower()
    
    if choice == 'y':
        simulator.run_all_scenarios()
    
    print("\n" + "="*70)
    print("✅ SIMULATION COMPLETE")
    print(f"✅ {len(simulator.threats_list)} threats detected and displayed in dashboard")
    print("✅ Dashboard will auto-refresh to show latest data")
    print("="*70)
