import re
import stdiomask
from typing import Dict, List

class PasswordAnalyzer:
    def __init__(self):
        self.common_passwords = self._load_common_passwords()
        
    def _load_common_passwords(self) -> List[str]:
        # Load a list of common passwords (in a real app, this would be from a file)
        return [
            'password', '123456', '123456789', '12345', 'qwerty',
            'password1', '12345678', '111111', '123123', '1234567890',
            'admin', 'welcome', 'monkey', 'sunshine', 'letmein'
        ]
    
    def analyze_password(self, password: str) -> Dict:
        """Analyze a password and return a dictionary of results"""
        if not password:
            return {"error": "Password cannot be empty"}
            
        length = len(password)
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = bool(re.search(r'[^a-zA-Z0-9]', password))
        is_common = password.lower() in self.common_passwords
        entropy = self._calculate_entropy(password)
        
        # Strength score (0-100)
        strength = 0
        strength += min(length * 4, 40)  # Max 40 points for length
        strength += 10 if has_upper else 0
        strength += 10 if has_lower else 0
        strength += 10 if has_digit else 0
        strength += 10 if has_special else 0
        strength = 0 if is_common else strength
        
        # Strength category
        if strength == 0 and is_common:
            category = "Very Weak (Common Password)"
        elif strength < 40:
            category = "Weak"
        elif strength < 70:
            category = "Moderate"
        elif strength < 90:
            category = "Strong"
        else:
            category = "Very Strong"
        
        # Recommendations
        recommendations = []
        if length < 12:
            recommendations.append("Use a longer password (at least 12 characters)")
        if not has_upper:
            recommendations.append("Include uppercase letters")
        if not has_lower:
            recommendations.append("Include lowercase letters")
        if not has_digit:
            recommendations.append("Include numbers")
        if not has_special:
            recommendations.append("Include special characters")
        if is_common:
            recommendations.append("Avoid common passwords")
        if not recommendations:
            recommendations.append("Your password meets all basic security requirements")
        
        return {
            "length": length,
            "has_upper": has_upper,
            "has_lower": has_lower,
            "has_digit": has_digit,
            "has_special": has_special,
            "is_common": is_common,
            "entropy": entropy,
            "strength_score": strength,
            "strength_category": category,
            "recommendations": recommendations
        }
    
    def _calculate_entropy(self, password: str) -> float:
        """Calculate password entropy in bits"""
        if not password:
            return 0.0
            
        # Determine the pool size
        pool_size = 0
        if any(c.islower() for c in password):
            pool_size += 26
        if any(c.isupper() for c in password):
            pool_size += 26
        if any(c.isdigit() for c in password):
            pool_size += 10
        if re.search(r'[^a-zA-Z0-9]', password):
            pool_size += 32  # Common special characters
            
        if pool_size == 0:
            return 0.0
            
        entropy = len(password) * (pool_size ** 0.5)
        return round(entropy, 2)
    
    def generate_report(self, analysis: Dict) -> str:
        """Generate a human-readable report from the analysis"""
        report = []
        report.append("Password Analysis Report")
        report.append("=" * 40)
        report.append(f"Length: {analysis['length']} characters")
        report.append(f"Contains uppercase: {'Yes' if analysis['has_upper'] else 'No'}")
        report.append(f"Contains lowercase: {'Yes' if analysis['has_lower'] else 'No'}")
        report.append(f"Contains digits: {'Yes' if analysis['has_digit'] else 'No'}")
        report.append(f"Contains special chars: {'Yes' if analysis['has_special'] else 'No'}")
        report.append(f"Common password: {'Yes' if analysis['is_common'] else 'No'}")
        report.append(f"Entropy: {analysis['entropy']} bits")
        report.append(f"Strength score: {analysis['strength_score']}/100")
        report.append(f"Strength category: {analysis['strength_category']}")
        report.append("\nRecommendations:")
        for rec in analysis['recommendations']:
            report.append(f"- {rec}")
        
        return "\n".join(report)

def main():
    analyzer = PasswordAnalyzer()
    print("Password Analyzer")
    print("=================")
    
    while True:
        try:
            password = stdiomask.getpass("Enter a password to analyze (or press Enter to quit): ", mask='*')
            if not password:
                print("Exiting...")
                break
                
            analysis = analyzer.analyze_password(password)
            report = analyzer.generate_report(analysis)
            print("\n" + report + "\n")
        except KeyboardInterrupt:
            print("\nOperation cancelled by user.")
            break
        except Exception as e:
            print(f"\nAn error occurred: {e}")
            break

if __name__ == "__main__":
    main()
