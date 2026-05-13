"""
Configuration file for Mission-Aware Cyber Threat Classification System
Defines mission phases, asset criticality levels, attack severity, and threat thresholds
"""

# Mission Phase Definitions
MISSION_PHASES = {
    'PEACETIME': {
        'urgency_multiplier': 1.0,
        'automation_level': 'MODERATE',
        'response_time': 'STANDARD'
    },
    'ACTIVE_MISSION': {
        'urgency_multiplier': 2.5,
        'automation_level': 'LIMITED',
        'response_time': 'IMMEDIATE'
    },
    'CRITICAL_OPERATIONS': {
        'urgency_multiplier': 3.5,
        'automation_level': 'MINIMAL',
        'response_time': 'INSTANT'
    }
}

# Asset Criticality Levels (1-5 scale)
ASSET_CRITICALITY = {
    'Command & Control Server': 5,
    'Command System': 5,
    'Surveillance System': 4,
    'Intelligence Database': 4,
    'Logistics Server': 3,
    'Communication Hub': 4,
    'Weapon System': 5,
    'Support Server': 2,
    'General Workstation': 1,
    'Training System': 1
}

# Attack Type Severity (1-5 scale)
ATTACK_SEVERITY = {
    'DDoS Attack': 4,
    'Brute Force Attack': 3,
    'Malware Infection': 5,
    'Phishing Attempt': 2,
    'SQL Injection': 4,
    'Zero-Day Exploit': 5,
    'Ransomware': 5,
    'Data Exfiltration': 5,
    'Man-in-the-Middle': 4,
    'Privilege Escalation': 4
}

# Threat Level Thresholds
THREAT_LEVELS = {
    'LOW': {'min': 0, 'max': 15, 'color': '🟢', 'action': 'MONITOR'},
    'MEDIUM': {'min': 15, 'max': 30, 'color': '🟡', 'action': 'INVESTIGATE'},
    'HIGH': {'min': 30, 'max': 50, 'color': '🟠', 'action': 'RESPOND'},
    'CRITICAL': {'min': 50, 'max': 100, 'color': '🔴', 'action': 'IMMEDIATE_ACTION'}
}

# Confidence Thresholds
CONFIDENCE_THRESHOLDS = {
    'HIGH': 0.85,
    'MEDIUM': 0.65,
    'LOW': 0.50
}

# Recommended Actions by Threat Level and Asset Type
RECOMMENDED_ACTIONS = {
    'CRITICAL': [
        'Isolate affected system immediately',
        'Block source IP address',
        'Alert Cyber Command & SOC Team',
        'Human authorization required before rollback',
        'Initiate incident response protocol'
    ],
    'HIGH': [
        'Increase monitoring on affected asset',
        'Block suspicious traffic',
        'Alert security team',
        'Prepare containment measures'
    ],
    'MEDIUM': [
        'Log and monitor activity',
        'Increase alert sensitivity',
        'Review security policies',
        'Schedule security audit'
    ],
    'LOW': [
        'Continue standard monitoring',
        'Update threat intelligence',
        'Document incident for analysis'
    ]
}

# Human-in-the-Loop Safety Settings
HITL_SETTINGS = {
    'require_approval_threshold': 50,  # Risk score above which human approval is required
    'auto_block_enabled': False,  # Never auto-block without human approval in critical missions
    'max_auto_response_level': 'MEDIUM'  # Maximum threat level for automated response
}
