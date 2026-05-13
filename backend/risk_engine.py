"""
Mission-Aware Risk Assessment Engine
Calculates risk scores based on AI predictions, mission context, and asset criticality
Provides threat prioritization and recommended actions
"""

import config
from datetime import datetime

class MissionAwareRiskEngine:
    def __init__(self):
        """Initialize the risk engine with configuration"""
        self.mission_phases = config.MISSION_PHASES
        self.asset_criticality = config.ASSET_CRITICALITY
        self.attack_severity = config.ATTACK_SEVERITY
        self.threat_levels = config.THREAT_LEVELS
        self.recommended_actions = config.RECOMMENDED_ACTIONS
        self.hitl_settings = config.HITL_SETTINGS
    
    def calculate_risk_score(self, attack_type, asset, mission_phase, ai_confidence):
        """
        Calculate mission-aware risk score
        
        Formula: Risk = (Asset_Criticality * Attack_Severity * Mission_Urgency * AI_Confidence) / 5
        
        Args:
            attack_type: Type of cyber attack detected
            asset: Target asset name
            mission_phase: Current mission phase (PEACETIME, ACTIVE_MISSION, etc.)
            ai_confidence: AI prediction confidence (0-1)
            
        Returns:
            float: Risk score (0-100)
        """
        # Get asset criticality (1-5)
        asset_crit = self.asset_criticality.get(asset, 3)  # Default to medium if unknown
        
        # Get attack severity (1-5)
        attack_sev = self.attack_severity.get(attack_type, 3)  # Default to medium if unknown
        
        # Get mission urgency multiplier
        mission_urgency = self.mission_phases[mission_phase]['urgency_multiplier']
        
        # Calculate base risk (weighted by confidence)
        base_risk = (asset_crit * attack_sev * mission_urgency * ai_confidence) / 5
        
        # Normalize to 0-100 scale
        risk_score = min(base_risk * 10, 100)
        
        return risk_score
    
    def determine_threat_level(self, risk_score):
        """Determine threat level based on risk score"""
        for level, thresholds in self.threat_levels.items():
            if thresholds['min'] <= risk_score < thresholds['max']:
                return level, thresholds
        
        # If risk exceeds maximum, return CRITICAL
        return 'CRITICAL', self.threat_levels['CRITICAL']
    
    def get_recommended_actions(self, threat_level, asset, attack_type):
        """Get recommended actions based on threat level"""
        actions = self.recommended_actions[threat_level].copy()
        
        # Add specific actions based on attack type
        if attack_type == 'Brute Force Attack':
            actions.insert(1, 'Enforce account lockout policy')
        elif attack_type == 'DDoS Attack':
            actions.insert(1, 'Activate DDoS mitigation service')
        elif attack_type == 'Malware Infection':
            actions.insert(1, 'Initiate malware containment protocol')
        elif attack_type == 'SQL Injection':
            actions.insert(1, 'Disable vulnerable database endpoint')
        elif attack_type == 'Zero-Day Exploit':
            actions.insert(1, 'Apply emergency patches if available')
        
        return actions
    
    def check_human_approval_required(self, risk_score, threat_level):
        """Determine if human approval is required"""
        if risk_score >= self.hitl_settings['require_approval_threshold']:
            return True
        if threat_level in ['CRITICAL', 'HIGH']:
            return True
        return False
    
    def assess_threat(self, prediction_result, asset, mission_phase):
        """
        Perform comprehensive threat assessment
        
        Args:
            prediction_result: dict from predictor with attack_type and confidence
            asset: Target asset name
            mission_phase: Current mission phase
            
        Returns:
            dict: Complete threat assessment
        """
        attack_type = prediction_result['attack_type']
        ai_confidence = prediction_result['confidence']
        
        # Calculate risk score
        risk_score = self.calculate_risk_score(
            attack_type, asset, mission_phase, ai_confidence
        )
        
        # Determine threat level
        threat_level, threat_info = self.determine_threat_level(risk_score)
        
        # Get recommended actions
        actions = self.get_recommended_actions(threat_level, asset, attack_type)
        
        # Check if human approval required
        human_approval = self.check_human_approval_required(risk_score, threat_level)
        
        # Get mission context
        mission_context = self.mission_phases[mission_phase]
        
        # Build assessment result
        assessment = {
            'attack_type': attack_type,
            'ai_confidence': ai_confidence,
            'confidence_level': prediction_result['confidence_level'],
            'asset': asset,
            'asset_criticality': self.asset_criticality.get(asset, 3),
            'attack_severity': self.attack_severity.get(attack_type, 3),
            'mission_phase': mission_phase,
            'mission_urgency': mission_context['urgency_multiplier'],
            'risk_score': risk_score,
            'threat_level': threat_level,
            'threat_color': threat_info['color'],
            'recommended_actions': actions,
            'human_approval_required': human_approval,
            'automation_level': mission_context['automation_level'],
            'response_time': mission_context['response_time'],
            'timestamp': datetime.now().strftime('%H:%M:%S UTC')
        }
        
        return assessment
    
    def format_threat_report(self, assessment, source_ip, dest_ip=None):
        """Format a detailed threat report for display"""
        report = f"""
{'='*50}
🚨 CYBER ATTACK DETECTED 🚨
{'='*50}

Time Detected       : {assessment['timestamp']}
Source IP           : {source_ip}
Target Asset        : {assessment['asset']}
Mission Phase       : {assessment['mission_phase']}

{'-'*50}
AI CLASSIFICATION
{'-'*50}
Attack Type         : {assessment['attack_type']}
AI Confidence       : {int(assessment['ai_confidence'] * 100)}%

{'-'*50}
MISSION-AWARE ASSESSMENT
{'-'*50}
Asset Criticality   : {'VERY HIGH' if assessment['asset_criticality'] == 5 else 'HIGH' if assessment['asset_criticality'] == 4 else 'MEDIUM' if assessment['asset_criticality'] == 3 else 'LOW'} ({assessment['asset_criticality']}/5)
Attack Severity     : {'VERY HIGH' if assessment['attack_severity'] == 5 else 'HIGH' if assessment['attack_severity'] == 4 else 'MEDIUM' if assessment['attack_severity'] == 3 else 'LOW'} ({assessment['attack_severity']}/5)
Mission Urgency     : {'MAXIMUM' if assessment['mission_urgency'] >= 3 else 'HIGH' if assessment['mission_urgency'] >= 2 else 'STANDARD'}

{'-'*50}
RISK EVALUATION
{'-'*50}
Calculated Risk     : {assessment['risk_score']:.1f}
Threat Level        : {assessment['threat_color']} {assessment['threat_level']}

{'-'*50}
RECOMMENDED ACTION
{'-'*50}
"""
        for action in assessment['recommended_actions']:
            report += f"✔ {action}\n"
        
        report += f"""
{'-'*50}
SYSTEM STATUS
{'-'*50}
Automation Level    : {assessment['automation_level']} (Human-in-the-loop)
Decision Safety     : {'VERIFIED' if assessment['human_approval_required'] else 'AUTOMATED'}
{'='*50}
"""
        return report

if __name__ == "__main__":
    # Example usage
    engine = MissionAwareRiskEngine()
    
    # Sample prediction result
    prediction = {
        'attack_type': 'Brute Force Attack',
        'confidence': 0.92,
        'confidence_level': 'HIGH'
    }
    
    # Assess threat
    assessment = engine.assess_threat(
        prediction,
        asset='Command & Control Server',
        mission_phase='ACTIVE_MISSION'
    )
    
    # Print formatted report
    report = engine.format_threat_report(assessment, '192.168.1.45')
    print(report)
